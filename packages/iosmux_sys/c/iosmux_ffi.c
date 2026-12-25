#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <time.h>
#include <unistd.h>
#include <dirent.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <poll.h>

#ifdef __linux__
#include <linux/futex.h>
#include <sys/syscall.h>
#endif

#include <openssl/evp.h>
#include <openssl/rand.h>
#include <curl/curl.h>

/* =========================================================================
 * Process, Identity, Time, Permissions & File Locking
 * ========================================================================= */

int32_t iosmux_getpid(void) {
    return (int32_t)getpid();
}

uint32_t iosmux_getuid(void) {
    return (uint32_t)getuid();
}

uint32_t iosmux_geteuid(void) {
    return (uint32_t)geteuid();
}

int64_t iosmux_sysconf_clk_tck(void) {
    long v = sysconf(_SC_CLK_TCK);
    return v > 0 ? (int64_t)v : 100;
}

int64_t iosmux_gethostname(uint8_t *buf, size_t cap) {
    if (!buf || cap == 0) return -1;
    char tmp[256];
    if (gethostname(tmp, sizeof(tmp)) != 0) return -1;
    tmp[sizeof(tmp) - 1] = '\0';
    size_t len = strlen(tmp);
    if (len > cap) len = cap;
    memcpy(buf, tmp, len);
    return (int64_t)len;
}

int32_t iosmux_kill(int32_t pid, int32_t sig) {
    if (kill((pid_t)pid, sig) == 0) return 0;
    return -errno;
}

int32_t iosmux_pid_alive(int32_t pid) {
    if (pid <= 0) return 0;
    if (kill((pid_t)pid, 0) == 0) return 1;
    return (errno == EPERM) ? 1 : 0;
}

int32_t iosmux_chmod(const char *path, uint32_t mode) {
    if (!path) return -EINVAL;
    if (chmod(path, (mode_t)mode) == 0) return 0;
    return -errno;
}

/* flags bitmask: 1=O_RDWR, 2=O_CREAT, 4=O_NOFOLLOW, 8=O_TRUNC, 16=O_APPEND */
int32_t iosmux_open_file(const char *path, int32_t flags_mask, uint32_t mode) {
    if (!path) return -EINVAL;
    int flags = O_CLOEXEC;
    if (flags_mask & 1) flags |= O_RDWR; else flags |= O_RDONLY;
    if (flags_mask & 2) flags |= O_CREAT;
#ifdef O_NOFOLLOW
    if (flags_mask & 4) flags |= O_NOFOLLOW;
#endif
    if (flags_mask & 8) flags |= O_TRUNC;
    if (flags_mask & 16) flags |= O_APPEND;
    int fd = open(path, flags, (mode_t)mode);
    if (fd < 0) return -errno;
    return (int32_t)fd;
}

int32_t iosmux_close_fd(int32_t fd) {
    if (fd < 0) return 0;
    if (close(fd) == 0) return 0;
    return -errno;
}

/* op bitmask: 1=LOCK_SH, 2=LOCK_EX, 4=LOCK_NB, 8=LOCK_UN */
/* returns 0 on ok, -11 (EAGAIN/EWOULDBLOCK) if busy, or -errno */
int32_t iosmux_flock_fd(int32_t fd, int32_t op_mask) {
    int op = 0;
    if (op_mask & 8) op |= LOCK_UN;
    else if (op_mask & 2) op |= LOCK_EX;
    else if (op_mask & 1) op |= LOCK_SH;
    if (op_mask & 4) op |= LOCK_NB;
    if (flock(fd, op) == 0) return 0;
    int e = errno;
    if (e == EWOULDBLOCK || e == EAGAIN) return -11;
    return -e;
}

int64_t iosmux_clock_realtime_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) return 0;
    return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
}

int64_t iosmux_clock_monotonic_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
}

void iosmux_sleep_ms(uint64_t ms) {
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000ULL);
    ts.tv_nsec = (long)((ms % 1000ULL) * 1000000ULL);
    while (nanosleep(&ts, &ts) == -1 && errno == EINTR) {}
}

/* =========================================================================
 * Detached Background Process Spawning (with own PGID)
 * ========================================================================= */

int32_t iosmux_spawn_bg(
    const uint8_t *argv_buf,
    size_t argv_buf_len,
    uint32_t argc,
    const char *cwd,
    const char *stdout_path,
    const char *stderr_path
) {
    if (!argv_buf || argc == 0 || argc > 1024) return -EINVAL;
    char **argv = (char **)calloc((size_t)argc + 1, sizeof(char *));
    if (!argv) return -ENOMEM;

    size_t pos = 0;
    for (uint32_t i = 0; i < argc; i++) {
        if (pos >= argv_buf_len) {
            free(argv);
            return -EINVAL;
        }
        argv[i] = (char *)(argv_buf + pos);
        while (pos < argv_buf_len && argv_buf[pos] != 0) pos++;
        if (pos >= argv_buf_len) {
            free(argv);
            return -EINVAL;
        }
        pos++;
    }
    argv[argc] = NULL;

    pid_t pid = fork();
    if (pid < 0) {
        int e = errno;
        free(argv);
        return -e;
    }
    if (pid == 0) {
        (void)setsid();
        if (cwd && cwd[0] != '\0') {
            if (chdir(cwd) != 0) _exit(126);
        }
        int devnull = open("/dev/null", O_RDONLY);
        if (devnull >= 0) {
            dup2(devnull, STDIN_FILENO);
            if (devnull > 2) close(devnull);
        }
        if (stdout_path && stdout_path[0] != '\0') {
            int out_fd = open(stdout_path, O_WRONLY | O_CREAT | O_APPEND, 0644);
            if (out_fd >= 0) {
                dup2(out_fd, STDOUT_FILENO);
                if (out_fd > 2) close(out_fd);
            }
        } else {
            int dn = open("/dev/null", O_WRONLY);
            if (dn >= 0) { dup2(dn, STDOUT_FILENO); if (dn > 2) close(dn); }
        }
        if (stderr_path && stderr_path[0] != '\0') {
            int err_fd = open(stderr_path, O_WRONLY | O_CREAT | O_APPEND, 0644);
            if (err_fd >= 0) {
                dup2(err_fd, STDERR_FILENO);
                if (err_fd > 2) close(err_fd);
            }
        } else {
            int dn = open("/dev/null", O_WRONLY);
            if (dn >= 0) { dup2(dn, STDERR_FILENO); if (dn > 2) close(dn); }
        }
        execvp(argv[0], argv);
        _exit(127);
    }
    free(argv);
    return (int32_t)pid;
}

/* =========================================================================
 * Unix Domain Socket Client (for QMP & agent-iphone daemon)
 * ========================================================================= */

int32_t iosmux_unix_connect(const char *sock_path, int32_t timeout_ms) {
    if (!sock_path) return -EINVAL;
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    size_t plen = strlen(sock_path);
    if (plen >= sizeof(addr.sun_path)) {
        close(fd);
        return -ENAMETOOLONG;
    }
    memcpy(addr.sun_path, sock_path, plen + 1);

    int rc = connect(fd, (struct sockaddr *)&addr, (socklen_t)sizeof(addr));
    if (rc < 0 && errno != EINPROGRESS && errno != EAGAIN) {
        int e = errno;
        close(fd);
        return -e;
    }
    if (rc < 0) {
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLOUT;
        pfd.revents = 0;
        int prc = poll(&pfd, 1, timeout_ms > 0 ? timeout_ms : 3000);
        if (prc <= 0) {
            int e = (prc == 0) ? ETIMEDOUT : errno;
            close(fd);
            return -e;
        }
        int so_err = 0;
        socklen_t slen = sizeof(so_err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) < 0 || so_err != 0) {
            close(fd);
            return -(so_err ? so_err : EIO);
        }
    }
    /* Switch back to blocking with read/write timeouts */
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) (void)fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
    if (timeout_ms > 0) {
        struct timeval tv;
        tv.tv_sec = timeout_ms / 1000;
        tv.tv_usec = (timeout_ms % 1000) * 1000;
        (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    }
    return (int32_t)fd;
}

int64_t iosmux_fd_write(int32_t fd, const uint8_t *buf, size_t len) {
    if (fd < 0 || (!buf && len > 0)) return -EINVAL;
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = write(fd, buf + sent, len - sent);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        sent += (size_t)n;
    }
    return (int64_t)sent;
}

int64_t iosmux_fd_read(int32_t fd, uint8_t *buf, size_t cap) {
    if (fd < 0 || (!buf && cap > 0)) return -EINVAL;
    for (;;) {
        ssize_t n = read(fd, buf, cap);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) return -errno;
        return (int64_t)n;
    }
}

/* =========================================================================
 * Symlink-Safe Subdir File Cleanup (for x86sim pool)
 * ========================================================================= */

static int is_symlink_at_fd(int parent_fd, const char *name) {
    struct stat st;
    if (fstatat(parent_fd, name, &st, AT_SYMLINK_NOFOLLOW) != 0) return 0;
    return S_ISLNK(st.st_mode) ? 1 : 0;
}

/* Walks root_path -> rel_components (NUL-separated, count=rel_count) -> sub_name
 * strictly with O_NOFOLLOW, then unlinks regular files inside sub_name.
 * Returns count unlinked (>=0), or -ELOOP if any symlink encountered, or -errno. */
int64_t iosmux_safe_clean_subdir(
    const char *root_path,
    const uint8_t *rel_buf,
    size_t rel_len,
    uint32_t rel_count,
    const char *sub_name
) {
    if (!root_path || !sub_name) return -EINVAL;
    int cur_fd = open(root_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (cur_fd < 0) return -errno;

    size_t pos = 0;
    for (uint32_t i = 0; i < rel_count; i++) {
        if (pos >= rel_len) { close(cur_fd); return -EINVAL; }
        const char *comp = (const char *)(rel_buf + pos);
        while (pos < rel_len && rel_buf[pos] != 0) pos++;
        if (pos >= rel_len) { close(cur_fd); return -EINVAL; }
        pos++;

        int next_fd = openat(cur_fd, comp, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (next_fd < 0) {
            int e = errno;
            if (e == ELOOP || is_symlink_at_fd(cur_fd, comp)) {
                close(cur_fd);
                return -ELOOP;
            }
            close(cur_fd);
            return -e;
        }
        close(cur_fd);
        cur_fd = next_fd;
    }

    int sub_fd = openat(cur_fd, sub_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (sub_fd < 0) {
        int e = errno;
        if (e == ELOOP || is_symlink_at_fd(cur_fd, sub_name)) {
            close(cur_fd);
            return -ELOOP;
        }
        close(cur_fd);
        return -e;
    }
    close(cur_fd);

    int dup_fd = fcntl(sub_fd, F_DUPFD_CLOEXEC, 0);
    if (dup_fd < 0) { int e = errno; close(sub_fd); return -e; }
    DIR *dirp = fdopendir(dup_fd);
    if (!dirp) { int e = errno; close(dup_fd); close(sub_fd); return -e; }

    int64_t removed = 0;
    for (;;) {
        struct dirent *ent = readdir(dirp);
        if (!ent) break;
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) continue;
        struct stat st;
        if (fstatat(sub_fd, ent->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) continue;
        if (!S_ISREG(st.st_mode)) continue;
        if (unlinkat(sub_fd, ent->d_name, 0) == 0) removed++;
    }
    closedir(dirp);
    close(sub_fd);
    return removed;
}

/* =========================================================================
 * SIMFB Shared Memory (mmap/munmap + Atomic u32 + Linux futex)
 * ========================================================================= */

uint64_t iosmux_shm_mmap(int32_t fd, uint64_t len, int32_t writable) {
    if (fd < 0 || len == 0) return 0;
    int prot = writable ? (PROT_READ | PROT_WRITE) : PROT_READ;
    void *p = mmap(NULL, (size_t)len, prot, MAP_SHARED, fd, 0);
    if (p == MAP_FAILED || p == NULL) return 0;
    return (uint64_t)(uintptr_t)p;
}

int32_t iosmux_shm_munmap(uint64_t addr, uint64_t len) {
    if (addr == 0 || len == 0) return 0;
    return munmap((void *)(uintptr_t)addr, (size_t)len) == 0 ? 0 : -errno;
}

uint32_t iosmux_shm_read_u32_acq(uint64_t addr, uint64_t off) {
    if (addr == 0) return 0;
    const uint32_t *ptr = (const uint32_t *)((const uint8_t *)(uintptr_t)addr + off);
    return __atomic_load_n(ptr, __ATOMIC_ACQUIRE);
}

void iosmux_shm_write_u32_rel(uint64_t addr, uint64_t off, uint32_t val) {
    if (addr == 0) return;
    uint32_t *ptr = (uint32_t *)((uint8_t *)(uintptr_t)addr + off);
    __atomic_store_n(ptr, val, __ATOMIC_RELEASE);
}

uint64_t iosmux_shm_copy_out(uint64_t addr, uint64_t off, uint8_t *dst, size_t len) {
    if (addr == 0 || (!dst && len > 0)) return 0;
    memcpy(dst, (const uint8_t *)(uintptr_t)addr + off, len);
    return (uint64_t)len;
}

uint64_t iosmux_shm_copy_in(uint64_t addr, uint64_t off, const uint8_t *src, size_t len) {
    if (addr == 0 || (!src && len > 0)) return 0;
    memcpy((uint8_t *)(uintptr_t)addr + off, src, len);
    return (uint64_t)len;
}

int32_t iosmux_futex_wait_u32(uint64_t addr, uint64_t off, uint32_t expected, uint64_t timeout_ms) {
#ifdef __linux__
    if (addr == 0) return -EINVAL;
    uint32_t *ptr = (uint32_t *)((uint8_t *)(uintptr_t)addr + off);
    struct timespec ts;
    ts.tv_sec = (time_t)(timeout_ms / 1000ULL);
    ts.tv_nsec = (long)((timeout_ms % 1000ULL) * 1000000ULL);
    long rc = syscall(SYS_futex, ptr, FUTEX_WAIT, expected, &ts, NULL, 0);
    if (rc == 0) return 0;
    return -errno;
#else
    (void)addr; (void)off; (void)expected;
    iosmux_sleep_ms(timeout_ms > 5 ? 5 : timeout_ms);
    return 0;
#endif
}

/* =========================================================================
 * Audited OpenSSL libcrypto Hashing & CSPRNG (Zero Unaudited Crypto)
 * ========================================================================= */

static void hex_encode_lower(const uint8_t *in, size_t len, uint8_t *out) {
    static const char HEX[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[i * 2]     = (uint8_t)HEX[(in[i] >> 4) & 0xF];
        out[i * 2 + 1] = (uint8_t)HEX[in[i] & 0xF];
    }
}

int32_t iosmux_sha256_hex(const uint8_t *data, size_t len, uint8_t *out, size_t out_len) {
    if (!out || out_len < 64) return -EINVAL;
    uint8_t digest[32];
    unsigned int dlen = 0;
    if (EVP_Digest(data ? data : (const uint8_t *)"", len, digest, &dlen, EVP_sha256(), NULL) != 1 || dlen != 32) {
        return -EIO;
    }
    hex_encode_lower(digest, 32, out);
    return 64;
}

int32_t iosmux_md5_hex(const uint8_t *data, size_t len, uint8_t *out, size_t out_len) {
    if (!out || out_len < 32) return -EINVAL;
    uint8_t digest[16];
    unsigned int dlen = 0;
    if (EVP_Digest(data ? data : (const uint8_t *)"", len, digest, &dlen, EVP_md5(), NULL) != 1 || dlen != 16) {
        return -EIO;
    }
    hex_encode_lower(digest, 16, out);
    return 32;
}

int32_t iosmux_random_bytes(uint8_t *out, size_t out_len) {
    if (!out && out_len > 0) return -EINVAL;
    if (out_len == 0) return 0;
    if (RAND_bytes(out, (int)out_len) != 1) return -EIO;
    return 0;
}

/* =========================================================================
 * Audited HTTPS/HTTP Client via libcurl + OpenSSL
 * ========================================================================= */

typedef struct {
    uint8_t *data;
    size_t len;
    size_t cap;
} IosmuxBuf;

typedef struct {
    int32_t status;
    int32_t curl_code;
    IosmuxBuf body;
    IosmuxBuf headers;
    char err[256];
} IosmuxHttpResp;

static size_t buf_write_cb(const void *ptr, size_t size, size_t nmemb, void *userdata) {
    size_t add = size * nmemb;
    IosmuxBuf *b = (IosmuxBuf *)userdata;
    if (b->len + add > 128ULL * 1024ULL * 1024ULL) return 0; /* 128 MiB safety cap */
    if (b->len + add + 1 > b->cap) {
        size_t new_cap = b->cap ? b->cap * 2 : 4096;
        while (new_cap < b->len + add + 1) new_cap *= 2;
        uint8_t *np = (uint8_t *)realloc(b->data, new_cap);
        if (!np) return 0;
        b->data = np;
        b->cap = new_cap;
    }
    memcpy(b->data + b->len, ptr, add);
    b->len += add;
    b->data[b->len] = 0;
    return add;
}

uint64_t iosmux_http_exec(
    const char *method,
    const char *url,
    const char *headers_lf,
    const uint8_t *body,
    size_t body_len,
    uint64_t connect_timeout_ms,
    uint64_t total_timeout_ms,
    int32_t follow_redirects
) {
    IosmuxHttpResp *r = (IosmuxHttpResp *)calloc(1, sizeof(IosmuxHttpResp));
    if (!r) return 0;
    if (!url || !method) {
        r->curl_code = -1;
        snprintf(r->err, sizeof(r->err), "null url or method");
        return (uint64_t)(uintptr_t)r;
    }

    CURL *curl = curl_easy_init();
    if (!curl) {
        r->curl_code = -1;
        snprintf(r->err, sizeof(r->err), "curl_easy_init failed");
        return (uint64_t)(uintptr_t)r;
    }

    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, follow_redirects ? 1L : 0L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
    if (connect_timeout_ms > 0) {
        curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, (long)connect_timeout_ms);
    }
    if (total_timeout_ms > 0) {
        curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, (long)total_timeout_ms);
    }

    if (strcmp(method, "GET") == 0) {
        curl_easy_setopt(curl, CURLOPT_HTTPGET, 1L);
    } else if (strcmp(method, "HEAD") == 0) {
        curl_easy_setopt(curl, CURLOPT_NOBODY, 1L);
    } else {
        curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, method);
        if (body && body_len > 0) {
            curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body);
            curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE_LARGE, (curl_off_t)body_len);
        } else if (strcmp(method, "POST") == 0 || strcmp(method, "PUT") == 0 || strcmp(method, "PATCH") == 0) {
            curl_easy_setopt(curl, CURLOPT_POSTFIELDS, "");
            curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, 0L);
        }
    }

    struct curl_slist *hdrs = NULL;
    if (headers_lf && headers_lf[0] != '\0') {
        const char *p = headers_lf;
        while (*p) {
            const char *nl = strchr(p, '\n');
            size_t seg = nl ? (size_t)(nl - p) : strlen(p);
            if (seg > 0 && p[seg - 1] == '\r') seg--;
            if (seg > 0) {
                char *line = (char *)malloc(seg + 1);
                if (line) {
                    memcpy(line, p, seg);
                    line[seg] = '\0';
                    hdrs = curl_slist_append(hdrs, line);
                    free(line);
                }
            }
            if (!nl) break;
            p = nl + 1;
        }
    }
    if (hdrs) {
        curl_easy_setopt(curl, CURLOPT_HTTPHEADER, hdrs);
    }

    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, buf_write_cb);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &r->body);
    curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, buf_write_cb);
    curl_easy_setopt(curl, CURLOPT_HEADERDATA, &r->headers);
    curl_easy_setopt(curl, CURLOPT_ERRORBUFFER, r->err);

    CURLcode res = curl_easy_perform(curl);
    r->curl_code = (int32_t)res;
    if (res == CURLE_OK) {
        long code = 0;
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &code);
        r->status = (int32_t)code;
    } else if (r->err[0] == '\0') {
        snprintf(r->err, sizeof(r->err), "%s", curl_easy_strerror(res));
    }

    if (hdrs) curl_slist_free_all(hdrs);
    curl_easy_cleanup(curl);
    return (uint64_t)(uintptr_t)r;
}

int32_t iosmux_http_resp_status(uint64_t handle) {
    if (!handle) return 0;
    return ((IosmuxHttpResp *)(uintptr_t)handle)->status;
}

int32_t iosmux_http_resp_curl_code(uint64_t handle) {
    if (!handle) return -1;
    return ((IosmuxHttpResp *)(uintptr_t)handle)->curl_code;
}

uint64_t iosmux_http_resp_body_len(uint64_t handle) {
    if (!handle) return 0;
    return (uint64_t)((IosmuxHttpResp *)(uintptr_t)handle)->body.len;
}

uint64_t iosmux_http_resp_body_copy(uint64_t handle, uint8_t *dst, size_t dst_len) {
    if (!handle || !dst) return 0;
    IosmuxHttpResp *r = (IosmuxHttpResp *)(uintptr_t)handle;
    size_t n = r->body.len < dst_len ? r->body.len : dst_len;
    if (n > 0) memcpy(dst, r->body.data, n);
    return (uint64_t)n;
}

uint64_t iosmux_http_resp_headers_len(uint64_t handle) {
    if (!handle) return 0;
    return (uint64_t)((IosmuxHttpResp *)(uintptr_t)handle)->headers.len;
}

uint64_t iosmux_http_resp_headers_copy(uint64_t handle, uint8_t *dst, size_t dst_len) {
    if (!handle || !dst) return 0;
    IosmuxHttpResp *r = (IosmuxHttpResp *)(uintptr_t)handle;
    size_t n = r->headers.len < dst_len ? r->headers.len : dst_len;
    if (n > 0) memcpy(dst, r->headers.data, n);
    return (uint64_t)n;
}

uint64_t iosmux_http_resp_err_len(uint64_t handle) {
    if (!handle) return 0;
    return (uint64_t)strlen(((IosmuxHttpResp *)(uintptr_t)handle)->err);
}

uint64_t iosmux_http_resp_err_copy(uint64_t handle, uint8_t *dst, size_t dst_len) {
    if (!handle || !dst) return 0;
    IosmuxHttpResp *r = (IosmuxHttpResp *)(uintptr_t)handle;
    size_t elen = strlen(r->err);
    size_t n = elen < dst_len ? elen : dst_len;
    if (n > 0) memcpy(dst, r->err, n);
    return (uint64_t)n;
}

void iosmux_http_resp_free(uint64_t handle) {
    if (!handle) return;
    IosmuxHttpResp *r = (IosmuxHttpResp *)(uintptr_t)handle;
    free(r->body.data);
    free(r->headers.data);
    free(r);
}

/* =========================================================================
 * Lightweight Process-Wide In-Memory TTL KV Cache + File Stat Helper
 * ========================================================================= */

#define IOSMUX_CACHE_SLOTS 64

typedef struct {
    char *key;
    char *val;
    size_t val_len;
    int64_t stored_ns;
    int32_t in_use;
} IosmuxCacheSlot;

static IosmuxCacheSlot g_cache_slots[IOSMUX_CACHE_SLOTS];

int64_t iosmux_stat_mtime_ns(const char *path) {
    if (!path) return -1;
    struct stat st;
    if (stat(path, &st) != 0) return -1;
#ifdef __APPLE__
    return (int64_t)st.st_mtimespec.tv_sec * 1000000000LL + (int64_t)st.st_mtimespec.tv_nsec;
#else
    return (int64_t)st.st_mtim.tv_sec * 1000000000LL + (int64_t)st.st_mtim.tv_nsec;
#endif
}

int64_t iosmux_stat_size(const char *path) {
    if (!path) return -1;
    struct stat st;
    if (stat(path, &st) != 0) return -1;
    return (int64_t)st.st_size;
}

static int find_cache_slot(const char *key) {
    if (!key) return -1;
    for (int i = 0; i < IOSMUX_CACHE_SLOTS; i++) {
        if (g_cache_slots[i].in_use && g_cache_slots[i].key && strcmp(g_cache_slots[i].key, key) == 0) {
            return i;
        }
    }
    return -1;
}

int64_t iosmux_cache_get_len(const char *key, int64_t ttl_ns) {
    int idx = find_cache_slot(key);
    if (idx < 0) return -1;
    if (ttl_ns > 0) {
        int64_t now = iosmux_clock_monotonic_ns();
        if (now < g_cache_slots[idx].stored_ns || (now - g_cache_slots[idx].stored_ns) >= ttl_ns) {
            return -1;
        }
    }
    return (int64_t)g_cache_slots[idx].val_len;
}

int64_t iosmux_cache_get_copy(const char *key, int64_t ttl_ns, uint8_t *dst, size_t dst_len) {
    int idx = find_cache_slot(key);
    if (idx < 0) return -1;
    if (ttl_ns > 0) {
        int64_t now = iosmux_clock_monotonic_ns();
        if (now < g_cache_slots[idx].stored_ns || (now - g_cache_slots[idx].stored_ns) >= ttl_ns) {
            return -1;
        }
    }
    size_t n = g_cache_slots[idx].val_len;
    if (n > dst_len) n = dst_len;
    if (n > 0 && dst && g_cache_slots[idx].val) {
        memcpy(dst, g_cache_slots[idx].val, n);
    }
    return (int64_t)n;
}

int32_t iosmux_cache_put(const char *key, const uint8_t *val, size_t val_len) {
    if (!key) return -1;
    int idx = find_cache_slot(key);
    if (idx < 0) {
        for (int i = 0; i < IOSMUX_CACHE_SLOTS; i++) {
            if (!g_cache_slots[i].in_use) {
                idx = i;
                break;
            }
        }
    }
    if (idx < 0) {
        /* Evict oldest slot */
        int oldest = 0;
        for (int i = 1; i < IOSMUX_CACHE_SLOTS; i++) {
            if (g_cache_slots[i].stored_ns < g_cache_slots[oldest].stored_ns) {
                oldest = i;
            }
        }
        idx = oldest;
    }
    char *kdup = strdup(key);
    if (!kdup) return -1;
    char *vdup = NULL;
    if (val_len > 0) {
        vdup = (char *)malloc(val_len);
        if (!vdup) {
            free(kdup);
            return -1;
        }
        memcpy(vdup, val, val_len);
    }
    free(g_cache_slots[idx].key);
    free(g_cache_slots[idx].val);
    g_cache_slots[idx].key = kdup;
    g_cache_slots[idx].val = vdup;
    g_cache_slots[idx].val_len = val_len;
    g_cache_slots[idx].stored_ns = iosmux_clock_monotonic_ns();
    g_cache_slots[idx].in_use = 1;
    return 0;
}

void iosmux_cache_del(const char *key) {
    int idx = find_cache_slot(key);
    if (idx < 0) return;
    free(g_cache_slots[idx].key);
    free(g_cache_slots[idx].val);
    g_cache_slots[idx].key = NULL;
    g_cache_slots[idx].val = NULL;
    g_cache_slots[idx].val_len = 0;
    g_cache_slots[idx].stored_ns = 0;
    g_cache_slots[idx].in_use = 0;
}
