//! Bounded in-memory async task registry implementing MCP Tasks (`io.modelcontextprotocol/tasks`).
//!
//! Supports `tasks/get`, `tasks/list`, `tasks/cancel`, `tasks/update`, and `tasks/result` for
//! long-running tool invocations (`iosmux_dev`, `iosmux_flow`, `iosmux_crawl`, `iosmux_simbox`,
//! `iosmux_launch_bench`, `iosmux_batch`).

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::task::AbortHandle;

use crate::session::generate_session_id;

/// Maximum number of retained tasks in [`TaskRegistry`] before oldest terminal tasks are evicted.
pub const MAX_RETAINED_TASKS: usize = 128;

/// Default poll hint returned on created/running MCP tasks (milliseconds).
const DEFAULT_POLL_INTERVAL_MS: u64 = 500;

/// Long-running MCP tools that support asynchronous execution via `params.task` or
/// `params._meta["io.modelcontextprotocol/task"]`.
pub const ASYNC_TASK_TOOLS: [&str; 6] = [
    "iosmux_dev",
    "iosmux_flow",
    "iosmux_crawl",
    "iosmux_simbox",
    "iosmux_launch_bench",
    "iosmux_batch",
];

/// Lifecycle state of an MCP async task.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskStatus {
    Working,
    InputRequired,
    Completed,
    Failed,
    Cancelled,
}

impl TaskStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Working => "working",
            Self::InputRequired => "input_required",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "working" => Some(Self::Working),
            "input_required" => Some(Self::InputRequired),
            "completed" => Some(Self::Completed),
            "failed" => Some(Self::Failed),
            "cancelled" => Some(Self::Cancelled),
            _ => None,
        }
    }

    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Failed | Self::Cancelled)
    }
}

/// Error returned by [`TaskRegistry`] operations, mapped cleanly to JSON-RPC error codes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TaskRegistryError {
    NotFound(String),
    InvalidParams(String),
    TaskError(String),
    CapacityExceeded(String),
}

impl TaskRegistryError {
    pub fn jsonrpc_code(&self) -> i64 {
        match self {
            Self::NotFound(_) => -32002,
            Self::InvalidParams(_) => -32602,
            Self::TaskError(_) | Self::CapacityExceeded(_) => -32000,
        }
    }

    pub fn message(&self) -> &str {
        match self {
            Self::NotFound(m)
            | Self::InvalidParams(m)
            | Self::TaskError(m)
            | Self::CapacityExceeded(m) => m,
        }
    }
}

struct TaskRecord {
    task_id: String,
    tool_name: String,
    session_id: String,
    ephemeral_stateless_session: bool,
    status: TaskStatus,
    status_message: Option<String>,
    progress: Option<Value>,
    created_at: String,
    created_instant: Instant,
    last_updated_at: String,
    ttl_ms: Option<u64>,
    poll_interval_ms: u64,
    result: Option<Value>,
    error: Option<String>,
    abort_handle: Option<AbortHandle>,
    seq: u64,
}

impl TaskRecord {
    fn is_expired(&self, now: Instant) -> bool {
        self.ttl_ms.is_some_and(|ttl| {
            now.saturating_duration_since(self.created_instant) >= Duration::from_millis(ttl)
        })
    }

    fn to_summary_json(&self) -> Value {
        let mut obj = Map::new();
        obj.insert("taskId".into(), Value::String(self.task_id.clone()));
        obj.insert(
            "status".into(),
            Value::String(self.status.as_str().to_string()),
        );
        obj.insert("createdAt".into(), Value::String(self.created_at.clone()));
        obj.insert(
            "lastUpdatedAt".into(),
            Value::String(self.last_updated_at.clone()),
        );
        obj.insert("pollInterval".into(), json!(self.poll_interval_ms));
        obj.insert("tool".into(), Value::String(self.tool_name.clone()));
        if let Some(ref msg) = self.status_message {
            obj.insert("statusMessage".into(), Value::String(msg.clone()));
        }
        if let Some(ref prog) = self.progress {
            obj.insert("progress".into(), prog.clone());
        }
        if let Some(ttl) = self.ttl_ms {
            obj.insert("ttl".into(), json!(ttl));
        }
        Value::Object(obj)
    }
}

struct TaskRegistryInner {
    tasks: HashMap<String, TaskRecord>,
    max_tasks: usize,
    pending_ephemeral_releases: Vec<String>,
}

fn sweep_expired_locked(inner: &mut TaskRegistryInner) {
    let now = Instant::now();
    let mut ts: Option<String> = None;
    for rec in inner.tasks.values_mut() {
        if !rec.status.is_terminal() && rec.is_expired(now) {
            if let Some(handle) = rec.abort_handle.take() {
                handle.abort();
            }
            rec.status = TaskStatus::Failed;
            rec.status_message = Some("task TTL expired".to_string());
            rec.error = Some("task TTL expired".to_string());
            rec.last_updated_at = ts.get_or_insert_with(now_iso8601_utc).clone();
            if rec.ephemeral_stateless_session {
                rec.ephemeral_stateless_session = false;
                inner
                    .pending_ephemeral_releases
                    .push(rec.session_id.clone());
            }
        }
    }
}

/// Bounded, thread-safe in-memory registry of MCP async tasks shared across an `McpServer`.
#[derive(Clone)]
pub struct TaskRegistry {
    inner: Arc<StdMutex<TaskRegistryInner>>,
    next_seq: Arc<AtomicU64>,
}

impl Default for TaskRegistry {
    fn default() -> Self {
        Self::new(MAX_RETAINED_TASKS)
    }
}

impl TaskRegistry {
    pub fn new(max_tasks: usize) -> Self {
        Self {
            inner: Arc::new(StdMutex::new(TaskRegistryInner {
                tasks: HashMap::new(),
                max_tasks: max_tasks.max(1),
                pending_ephemeral_releases: Vec::new(),
            })),
            next_seq: Arc::new(AtomicU64::new(1)),
        }
    }

    /// Enforce `ttl_ms` on all active tasks, aborting any expired `Working` / `InputRequired`
    /// tasks, marking them `Failed("task TTL expired")`, and returning ephemeral stateless
    /// session IDs that must be released by the caller.
    pub fn sweep_expired_tasks(&self) -> Vec<String> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        sweep_expired_locked(&mut inner);
        std::mem::take(&mut inner.pending_ephemeral_releases)
    }

    /// Number of tasks currently retained in the registry.
    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .tasks
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Allocate a new task in `Working` state, evicting the oldest terminal task if at capacity.
    pub fn create_task(
        &self,
        tool_name: &str,
        session_id: &str,
        ephemeral_stateless_session: bool,
        ttl_ms: Option<u64>,
    ) -> Result<(String, Value), TaskRegistryError> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        sweep_expired_locked(&mut inner);
        let now_inst = Instant::now();
        while inner.tasks.len() >= inner.max_tasks {
            let evict_target = inner
                .tasks
                .iter()
                .filter(|(_, rec)| rec.status.is_terminal())
                .min_by_key(|(_, rec)| (!rec.is_expired(now_inst), rec.seq))
                .map(|(k, _)| k.clone());
            if let Some(evict_id) = evict_target {
                inner.tasks.remove(&evict_id);
            } else {
                return Err(TaskRegistryError::CapacityExceeded(format!(
                    "maximum active MCP tasks ({}) reached",
                    inner.max_tasks
                )));
            }
        }

        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        let suffix = generate_session_id();
        let task_id = format!("task-{seq}-{}", &suffix[..12.min(suffix.len())]);
        let now = now_iso8601_utc();
        let rec = TaskRecord {
            task_id: task_id.clone(),
            tool_name: tool_name.to_string(),
            session_id: session_id.to_string(),
            ephemeral_stateless_session,
            status: TaskStatus::Working,
            status_message: None,
            progress: None,
            created_at: now.clone(),
            created_instant: now_inst,
            last_updated_at: now,
            ttl_ms,
            poll_interval_ms: DEFAULT_POLL_INTERVAL_MS,
            result: None,
            error: None,
            abort_handle: None,
            seq,
        };
        let summary = rec.to_summary_json();
        inner.tasks.insert(task_id.clone(), rec);
        Ok((task_id, summary))
    }

    /// Attach a `tokio::task::AbortHandle` to a newly spawned task. If the task was already
    /// cancelled or expired concurrently before the handle was attached, aborts it immediately.
    pub fn attach_abort_handle(&self, task_id: &str, handle: AbortHandle) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        sweep_expired_locked(&mut inner);
        if let Some(rec) = inner.tasks.get_mut(task_id) {
            if rec.status.is_terminal() {
                handle.abort();
            } else {
                rec.abort_handle = Some(handle);
            }
        }
    }

    /// Mark a running task as `Completed` with its final MCP tool result object.
    /// Does not overwrite if the task was already transitioned to a terminal state (e.g. cancelled).
    pub fn complete_task(&self, task_id: &str, result: Value) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(rec) = inner.tasks.get_mut(task_id)
            && !rec.status.is_terminal()
        {
            rec.status = TaskStatus::Completed;
            rec.result = Some(result);
            rec.error = None;
            rec.abort_handle = None;
            rec.last_updated_at = now_iso8601_utc();
        }
    }

    /// Mark a running task as `Failed` with an error message.
    /// Does not overwrite if the task was already transitioned to a terminal state (e.g. cancelled).
    pub fn fail_task(&self, task_id: &str, error_message: String) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(rec) = inner.tasks.get_mut(task_id)
            && !rec.status.is_terminal()
        {
            rec.status = TaskStatus::Failed;
            rec.status_message = Some(error_message.clone());
            rec.error = Some(error_message);
            rec.abort_handle = None;
            rec.last_updated_at = now_iso8601_utc();
        }
    }

    /// Retrieve summary metadata for `task_id` (`tasks/get`).
    pub fn get_task(&self, task_id: &str) -> Result<Value, TaskRegistryError> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        sweep_expired_locked(&mut inner);
        let rec = inner
            .tasks
            .get(task_id)
            .ok_or_else(|| TaskRegistryError::NotFound(format!("task not found: {task_id}")))?;
        Ok(rec.to_summary_json())
    }

    /// List tasks with optional cursor and limit pagination (`tasks/list`).
    pub fn list_tasks(
        &self,
        cursor: Option<&str>,
        limit: Option<usize>,
    ) -> Result<Value, TaskRegistryError> {
        let after_seq = match cursor.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => {
                let digits = raw.strip_prefix("seq:").unwrap_or(raw);
                digits.parse::<u64>().map_err(|_| {
                    TaskRegistryError::InvalidParams(format!("invalid cursor `{raw}`"))
                })?
            }
            None => 0,
        };
        let limit = match limit {
            Some(0) => {
                return Err(TaskRegistryError::InvalidParams(
                    "`limit` must be >= 1".to_string(),
                ));
            }
            Some(n) => n.min(MAX_RETAINED_TASKS),
            None => 50,
        };

        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        sweep_expired_locked(&mut inner);
        let mut ordered: Vec<&TaskRecord> = inner
            .tasks
            .values()
            .filter(|rec| rec.seq > after_seq)
            .collect();
        ordered.sort_by_key(|rec| rec.seq);

        let has_more = ordered.len() > limit;
        let page: Vec<&TaskRecord> = ordered.into_iter().take(limit).collect();
        let next_cursor = if has_more {
            page.last().map(|r| r.seq.to_string())
        } else {
            None
        };
        let items: Vec<Value> = page.into_iter().map(TaskRecord::to_summary_json).collect();

        let mut out = Map::new();
        out.insert("tasks".into(), Value::Array(items));
        if let Some(nc) = next_cursor {
            out.insert("nextCursor".into(), Value::String(nc));
        }
        Ok(Value::Object(out))
    }

    /// Cancel a running task (`tasks/cancel`), aborting its background `JoinHandle`.
    /// Returns `(task_summary, optional_ephemeral_session_id_to_release)`.
    pub fn cancel_task(&self, task_id: &str) -> Result<(Value, Option<String>), TaskRegistryError> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        sweep_expired_locked(&mut inner);
        let rec = inner
            .tasks
            .get_mut(task_id)
            .ok_or_else(|| TaskRegistryError::NotFound(format!("task not found: {task_id}")))?;
        match rec.status {
            TaskStatus::Cancelled => return Ok((rec.to_summary_json(), None)),
            TaskStatus::Completed | TaskStatus::Failed => {
                return Err(TaskRegistryError::InvalidParams(format!(
                    "cannot cancel task `{task_id}` in terminal state `{}`",
                    rec.status.as_str()
                )));
            }
            TaskStatus::Working | TaskStatus::InputRequired => {}
        }
        if let Some(handle) = rec.abort_handle.take() {
            handle.abort();
        }
        rec.status = TaskStatus::Cancelled;
        rec.status_message = Some("cancelled by client".to_string());
        rec.last_updated_at = now_iso8601_utc();
        let ephemeral_sid = if rec.ephemeral_stateless_session {
            rec.ephemeral_stateless_session = false;
            Some(rec.session_id.clone())
        } else {
            None
        };
        Ok((rec.to_summary_json(), ephemeral_sid))
    }

    /// Update status / statusMessage / progress metadata for `task_id` (`tasks/update`).
    /// Returns `(task_summary, optional_ephemeral_session_id_to_release)`.
    pub fn update_task(
        &self,
        task_id: &str,
        status: Option<TaskStatus>,
        status_message: Option<String>,
        progress: Option<Value>,
    ) -> Result<(Value, Option<String>), TaskRegistryError> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        sweep_expired_locked(&mut inner);
        let rec = inner
            .tasks
            .get_mut(task_id)
            .ok_or_else(|| TaskRegistryError::NotFound(format!("task not found: {task_id}")))?;
        let mut ephemeral_to_release = None;

        if let Some(new_status) = status {
            if rec.status.is_terminal() && new_status != rec.status {
                return Err(TaskRegistryError::InvalidParams(format!(
                    "cannot transition task `{task_id}` from terminal state `{}` to `{}`",
                    rec.status.as_str(),
                    new_status.as_str()
                )));
            }
            if new_status.is_terminal() && !rec.status.is_terminal() {
                if let Some(handle) = rec.abort_handle.take() {
                    handle.abort();
                }
                if rec.ephemeral_stateless_session {
                    rec.ephemeral_stateless_session = false;
                    ephemeral_to_release = Some(rec.session_id.clone());
                }
            }
            if new_status == TaskStatus::Failed && rec.error.is_none() {
                rec.error = status_message
                    .clone()
                    .or_else(|| Some("marked failed via tasks/update".to_string()));
            }
            rec.status = new_status;
        }
        if let Some(msg) = status_message {
            rec.status_message = Some(msg);
        }
        if let Some(prog) = progress {
            rec.progress = Some(prog);
        }
        rec.last_updated_at = now_iso8601_utc();
        Ok((rec.to_summary_json(), ephemeral_to_release))
    }

    /// Retrieve the final result of a completed task (`tasks/result`).
    /// Returns an error if the task is still working, failed, or cancelled.
    pub fn get_task_result(
        &self,
        task_id: &str,
        include_result_type: bool,
    ) -> Result<Value, TaskRegistryError> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        sweep_expired_locked(&mut inner);
        let rec = inner
            .tasks
            .get(task_id)
            .ok_or_else(|| TaskRegistryError::NotFound(format!("task not found: {task_id}")))?;
        match rec.status {
            TaskStatus::Completed => {
                let mut res = rec
                    .result
                    .clone()
                    .unwrap_or_else(|| json!({ "content": [], "isError": false }));
                if let Some(obj) = res.as_object_mut() {
                    if include_result_type {
                        obj.insert("resultType".into(), Value::String("complete".into()));
                    } else {
                        obj.remove("resultType");
                    }
                }
                Ok(res)
            }
            TaskStatus::Working | TaskStatus::InputRequired => Err(TaskRegistryError::TaskError(
                format!("task `{task_id}` is still {}", rec.status.as_str()),
            )),
            TaskStatus::Cancelled => Err(TaskRegistryError::TaskError(format!(
                "task `{task_id}` was cancelled"
            ))),
            TaskStatus::Failed => {
                let detail = rec
                    .error
                    .as_deref()
                    .or(rec.status_message.as_deref())
                    .unwrap_or("unknown error");
                Err(TaskRegistryError::TaskError(format!(
                    "task `{task_id}` failed: {detail}"
                )))
            }
        }
    }
}

/// Format current UTC wall-clock time as ISO-8601 (`YYYY-MM-DDTHH:MM:SS.mmmZ`) with zero external deps.
fn now_iso8601_utc() -> String {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let total_secs = dur.as_secs();
    let millis = dur.subsec_millis();
    let days = (total_secs / 86_400) as i64;
    let secs_of_day = total_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    // Howard Hinnant's civil-from-days algorithm (UTC proleptic Gregorian calendar).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn ttl_expiration_aborts_working_task_releases_ephemeral_and_reclaims_capacity() {
        let reg = TaskRegistry::new(2);

        // Spawn two wedged Working tasks with short TTLs filling the registry to capacity.
        let (t1, _) = reg
            .create_task("iosmux_flow", "eph-sess-1", true, Some(30))
            .unwrap();
        let h1 = tokio::spawn(async {
            tokio::time::sleep(Duration::from_secs(60)).await;
        });
        reg.attach_abort_handle(&t1, h1.abort_handle());

        let (t2, _) = reg
            .create_task("iosmux_flow", "eph-sess-2", true, Some(30))
            .unwrap();
        let h2 = tokio::spawn(async {
            tokio::time::sleep(Duration::from_secs(60)).await;
        });
        reg.attach_abort_handle(&t2, h2.abort_handle());

        // Before TTL expires, a 3rd task must hit CapacityExceeded.
        let cap_err = reg
            .create_task("iosmux_flow", "sess-3", false, Some(5_000))
            .unwrap_err();
        assert!(matches!(cap_err, TaskRegistryError::CapacityExceeded(_)));

        // After TTL expires, get_task transitions to Failed("task TTL expired"), aborts tasks,
        // sweep_expired_tasks returns ephemeral session IDs, and create_task reclaims capacity.
        tokio::time::sleep(Duration::from_millis(60)).await;
        let summary1 = reg.get_task(&t1).unwrap();
        assert_eq!(summary1["status"], "failed");
        assert_eq!(summary1["statusMessage"], "task TTL expired");

        let res1 = reg.get_task_result(&t1, true).unwrap_err();
        assert!(matches!(res1, TaskRegistryError::TaskError(m) if m.contains("task TTL expired")));

        assert!(
            h1.await.unwrap_err().is_cancelled(),
            "expired task's AbortHandle must be aborted"
        );
        assert!(
            h2.await.unwrap_err().is_cancelled(),
            "second expired task's AbortHandle must be aborted"
        );

        let mut released = reg.sweep_expired_tasks();
        released.sort();
        assert_eq!(released, vec!["eph-sess-1", "eph-sess-2"]);
        // Draining again returns empty (no double-release).
        assert!(reg.sweep_expired_tasks().is_empty());

        // Creating a new task now succeeds by evicting expired terminal tasks.
        let (t3, summary3) = reg
            .create_task("iosmux_flow", "sess-3", false, Some(5_000))
            .unwrap();
        assert_eq!(summary3["status"], "working");
        assert_eq!(reg.get_task(&t3).unwrap()["status"], "working");
    }
}
