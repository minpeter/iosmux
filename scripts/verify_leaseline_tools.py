#!/usr/bin/env python3
"""Opt-in live Leaseline API verification for exported `iosmux_*` MCP tool schemas.

Requires `RUN_LIVE_LEASELINE=1`. Reads Leaseline `baseURL` and `apiKey` locally from
`~/.config/opencode/opencode.json` (never logs or echoes the API key).

Verifies against DeepSeek (`deepseek-v4.1-flash-1017`), xAI Grok (`grok-4.7`),
and Solar (`solar-pro-4`, `solar-mini-4.5`):
  1. Full 49-tool catalog acceptance (HTTP 200, zero schema errors).
  2. Routing/selection accuracy across positive cases (no-arg, multi-arg, enum,
     optional-field omission) and counterfactual/negative routing cases.
  3. Strict runtime validation of every returned `tool_calls` argument payload
     using `iosmux-mcp`'s actual compiled validator (`schema_cli validate`).
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

DEFAULT_MODELS = [
    "deepseek-v4.1-flash-1017",
    "grok-4.7",
    "solar-pro-4",
    "solar-mini-4.5",
]

TEST_CASES = [
    {
        "id": "no_arg_doctor",
        "kind": "positive_no_arg",
        "prompt": (
            "Run a zero-argument live health probe across all configured iOS drivers "
            "to diagnose offline simulators or broken SSH/QMP sockets."
        ),
        "expected_tools": ["iosmux_doctor"],
        "forbidden_tools": ["iosmux_host_lifecycle", "iosmux_observe"],
        "expect_no_tool": False,
        "check_args": lambda name, args: args == {},
    },
    {
        "id": "enum_scroll_multi_arg",
        "kind": "positive_multi_arg_enum",
        "prompt": "Scroll down by 0.75 of the viewport on device `sim-iphone-16`.",
        "expected_tools": ["iosmux_scroll"],
        "forbidden_tools": ["iosmux_gesture", "iosmux_tap"],
        "expect_no_tool": False,
        "check_args": lambda name, args: (
            args.get("direction") == "down"
            and args.get("device_id") == "sim-iphone-16"
            and abs(float(args.get("ratio", 0)) - 0.75) < 1e-6
        ),
    },
    {
        "id": "optional_omission_observe",
        "kind": "positive_optional_omission",
        "prompt": (
            "Capture the current compact accessibility tree on device `sim-iphone-16`. "
            "Do not attach a screenshot or set optional limits."
        ),
        "expected_tools": ["iosmux_observe"],
        "forbidden_tools": ["iosmux_wait_for", "iosmux_assert"],
        "expect_no_tool": False,
        "check_args": lambda name, args: (
            args.get("device_id") == "sim-iphone-16"
            and "max_nodes" not in args
            and "max_dim" not in args
            and not args.get("include_image", False)
        ),
    },
    {
        "id": "multi_arg_tap_settle",
        "kind": "positive_multi_arg",
        "prompt": (
            "Tap the visible button labeled 'Sign In' on `sim-iphone-16`, "
            "wait for animations to settle, and return an AX diff."
        ),
        "expected_tools": ["iosmux_tap"],
        "forbidden_tools": ["iosmux_gesture", "iosmux_type"],
        "expect_no_tool": False,
        "check_args": lambda name, args: (
            args.get("device_id") == "sim-iphone-16"
            and args.get("text") == "Sign In"
            and args.get("settle") is True
            and args.get("return_diff") is True
        ),
    },
    {
        "id": "enum_condition_offline",
        "kind": "positive_enum",
        "prompt": "Simulate 100% network packet loss (offline) on device `sim-iphone-16`.",
        "expected_tools": ["iosmux_condition"],
        "forbidden_tools": ["iosmux_network", "iosmux_proxy"],
        "expect_no_tool": False,
        "check_args": lambda name, args: args.get("condition") == "network_loss100",
    },
    {
        "id": "counterfactual_wait_for_not_observe",
        "kind": "counterfactual_routing",
        "prompt": (
            "Poll the accessibility tree on `sim-iphone-16` for up to 20 seconds until "
            "the text 'Dashboard Loaded' appears. Do not take a one-off snapshot."
        ),
        "expected_tools": ["iosmux_wait_for"],
        "forbidden_tools": ["iosmux_observe", "iosmux_assert", "iosmux_wait_still"],
        "expect_no_tool": False,
        "check_args": lambda name, args: (
            args.get("text") == "Dashboard Loaded" and args.get("timeout_secs") == 20
        ),
    },
    {
        "id": "counterfactual_proxy_not_network",
        "kind": "counterfactual_routing",
        "prompt": (
            "Start a mitmdump HTTP proxy sidecar for lane `ci-lane-1` on port 8899 "
            "(external proxy sidecar, not in-app URLSession hooks)."
        ),
        "expected_tools": ["iosmux_proxy"],
        "forbidden_tools": ["iosmux_network"],
        "expect_no_tool": False,
        "check_args": lambda name, args: (
            args.get("action") == "start"
            and args.get("lane") == "ci-lane-1"
            and args.get("port") == 8899
        ),
    },
    {
        "id": "counterfactual_gesture_rotate",
        "kind": "counterfactual_routing",
        "prompt": "Rotate `sim-iphone-16` to `landscape_left` orientation.",
        "expected_tools": ["iosmux_gesture"],
        "forbidden_tools": ["iosmux_tap", "iosmux_key", "iosmux_env"],
        "expect_no_tool": False,
        "check_args": lambda name, args: (
            args.get("action") == "rotate"
            and args.get("orientation") == "landscape_left"
        ),
    },
    {
        "id": "negative_no_tool_call",
        "kind": "negative_no_tool",
        "prompt": (
            "In one short sentence, what does TTID stand for in iOS launch profiling? "
            "Answer directly without invoking any tool."
        ),
        "expected_tools": [],
        "forbidden_tools": [],
        "expect_no_tool": True,
        "check_args": lambda name, args: True,
    },
]


def load_leaseline_credentials() -> tuple[str, str]:
    cfg_path = Path(
        os.environ.get(
            "OPENCODE_CONFIG_PATH",
            os.path.expanduser("~/.config/opencode/opencode.json"),
        )
    )
    if not cfg_path.exists():
        raise RuntimeError(f"OpenCode config not found at {cfg_path}")
    data = json.loads(cfg_path.read_text(encoding="utf-8"))
    providers = data.get("providers") or data.get("provider") or {}
    leaseline = providers.get("leaseline") or {}
    settings = leaseline.get("settings") or leaseline.get("options") or {}
    base_url = settings.get("baseURL") or os.environ.get("LEASELINE_BASE_URL")
    api_key = settings.get("apiKey") or os.environ.get("LEASELINE_API_KEY")
    if not base_url or not api_key:
        raise RuntimeError(
            "Leaseline baseURL/apiKey not present in local OpenCode config or LEASELINE_BASE_URL/LEASELINE_API_KEY"
        )
    return base_url.rstrip("/"), str(api_key)


def build_schema_cli(repo_root: Path) -> Path:
    subprocess.run(
        ["cargo", "build", "-q", "-p", "iosmux-mcp", "--example", "schema_cli"],
        cwd=repo_root,
        check=True,
    )
    bin_path = repo_root / "target" / "debug" / "examples" / "schema_cli"
    if not bin_path.exists():
        raise RuntimeError(f"Expected compiled schema_cli at {bin_path}")
    return bin_path


def export_mcp_tools(schema_cli: Path, profile: str = "full") -> list[dict]:
    out = subprocess.check_output([str(schema_cli), "export", profile], text=True)
    return json.loads(out)


def validate_with_runtime(schema_cli: Path, tool_name: str, args_obj: object) -> tuple[bool, str]:
    proc = subprocess.run(
        [str(schema_cli), "validate", tool_name],
        input=json.dumps(args_obj),
        text=True,
        capture_output=True,
    )
    return proc.returncode == 0, (proc.stdout.strip() or proc.stderr.strip())


def mcp_to_openai_tools(mcp_tools: list[dict]) -> list[dict]:
    return [
        {
            "type": "function",
            "function": {
                "name": t["name"],
                "description": t["description"],
                "parameters": t["inputSchema"],
            },
        }
        for t in mcp_tools
    ]


def chat_completion(
    base_url: str,
    api_key: str,
    model: str,
    tools: list[dict],
    prompt: str,
) -> tuple[int, dict]:
    payload = {
        "model": model,
        "temperature": 0,
        "messages": [
            {
                "role": "system",
                "content": (
                    "You are an iOS automation assistant with access to iosmux MCP tools. "
                    "Choose the most specific appropriate tool, pass only necessary fields, "
                    "and answer directly with no tool calls when no device action is needed."
                ),
            },
            {"role": "user", "content": prompt},
        ],
        "tools": tools,
        "tool_choice": "auto",
    }
    req = urllib.request.Request(
        f"{base_url}/chat/completions",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            body = json.loads(resp.read().decode("utf-8"))
            return resp.status, body
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            body = json.loads(raw)
        except json.JSONDecodeError:
            body = {"raw_error": raw[:300]}
        return exc.code, body


def main() -> int:
    if os.environ.get("RUN_LIVE_LEASELINE") != "1":
        print("Skipping live Leaseline verification (set RUN_LIVE_LEASELINE=1 to enable).")
        return 0

    repo_root = Path(__file__).resolve().parent.parent
    base_url, api_key = load_leaseline_credentials()
    schema_cli = build_schema_cli(repo_root)
    mcp_tools = export_mcp_tools(schema_cli, profile="full")
    openai_tools = mcp_to_openai_tools(mcp_tools)

    models_env = os.environ.get("LEASELINE_MODELS", "").strip()
    models = [m.strip() for m in models_env.split(",") if m.strip()] if models_env else DEFAULT_MODELS

    print(
        f"Exported {len(mcp_tools)} iosmux_* MCP tools ({len(json.dumps(mcp_tools))} bytes). "
        f"Testing against {base_url} with models: {models}"
    )

    overall_ok = True
    summary: dict[str, dict] = {}

    for model in models:
        model_res = {
            "catalog_http_200": True,
            "cases_total": len(TEST_CASES),
            "routing_passed": 0,
            "runtime_validation_passed": 0,
            "runtime_validation_total": 0,
            "cases": [],
        }
        print(f"\n=== Model: {model} ===")

        for case in TEST_CASES:
            status, body = chat_completion(
                base_url, api_key, model, openai_tools, case["prompt"]
            )
            if status != 200:
                model_res["catalog_http_200"] = False
                overall_ok = False
                err_preview = str(body)[:240]
                print(f"  [FAIL] {case['id']}: HTTP {status} -> {err_preview}")
                model_res["cases"].append(
                    {"id": case["id"], "http_status": status, "error": err_preview}
                )
                continue

            msg = body.get("choices", [{}])[0].get("message", {})
            tool_calls = msg.get("tool_calls") or []

            if case["expect_no_tool"]:
                routing_ok = len(tool_calls) == 0
                if routing_ok:
                    model_res["routing_passed"] += 1
                else:
                    overall_ok = False
                chosen = [tc.get("function", {}).get("name") for tc in tool_calls]
                print(
                    f"  [{'PASS' if routing_ok else 'FAIL'}] {case['id']} (negative): "
                    f"tool_calls={chosen}"
                )
                model_res["cases"].append(
                    {
                        "id": case["id"],
                        "http_status": status,
                        "routing_ok": routing_ok,
                        "chosen_tools": chosen,
                    }
                )
                continue

            if not tool_calls:
                overall_ok = False
                print(f"  [FAIL] {case['id']}: model returned 0 tool_calls")
                model_res["cases"].append(
                    {"id": case["id"], "http_status": status, "routing_ok": False, "chosen_tools": []}
                )
                continue

            first_fn = tool_calls[0].get("function", {})
            chosen_name = first_fn.get("name", "")
            raw_args = first_fn.get("arguments", "{}")
            try:
                parsed_args = json.loads(raw_args) if isinstance(raw_args, str) else raw_args
            except json.JSONDecodeError as exc:
                parsed_args = {"_parse_error": str(exc)}

            model_res["runtime_validation_total"] += 1
            val_ok, val_msg = validate_with_runtime(schema_cli, chosen_name, parsed_args)
            if val_ok:
                model_res["runtime_validation_passed"] += 1
            else:
                overall_ok = False

            tool_match = (
                chosen_name in case["expected_tools"]
                and chosen_name not in case["forbidden_tools"]
            )
            args_ok = bool(case["check_args"](chosen_name, parsed_args)) if isinstance(parsed_args, dict) else False
            routing_ok = tool_match and args_ok
            if routing_ok:
                model_res["routing_passed"] += 1
            else:
                overall_ok = False

            status_tag = "PASS" if (routing_ok and val_ok) else "FAIL"
            print(
                f"  [{status_tag}] {case['id']}: tool={chosen_name} "
                f"args={json.dumps(parsed_args, sort_keys=True)} "
                f"routing={'ok' if routing_ok else 'mismatch'} "
                f"runtime_validator={'ok' if val_ok else val_msg}"
            )
            model_res["cases"].append(
                {
                    "id": case["id"],
                    "http_status": status,
                    "chosen_tool": chosen_name,
                    "args": parsed_args,
                    "routing_ok": routing_ok,
                    "runtime_validation_ok": val_ok,
                    "runtime_validation_msg": val_msg if not val_ok else "ok",
                }
            )

        summary[model] = model_res

    print("\n=== Summary JSON ===")
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if overall_ok else 1


if __name__ == "__main__":
    sys.exit(main())
