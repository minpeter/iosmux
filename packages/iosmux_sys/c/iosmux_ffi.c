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
#include <pthread.h>

#ifdef __linux__
#include <linux/futex.h>
#include <sys/syscall.h>
#endif

#include <openssl/evp.h>
#include <openssl/rand.h>
#include <curl/curl.h>
#include <zlib.h>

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

static pthread_once_t g_curl_init_once = PTHREAD_ONCE_INIT;

static void iosmux_curl_global_init_fn(void) {
    (void)curl_global_init(CURL_GLOBAL_DEFAULT);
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

    (void)pthread_once(&g_curl_init_once, iosmux_curl_global_init_fn);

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
    curl_easy_setopt(curl, CURLOPT_SSLVERSION, (long)CURL_SSLVERSION_TLSv1_2);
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
static pthread_mutex_t g_cache_mu = PTHREAD_MUTEX_INITIALIZER;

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

static int find_cache_slot_locked(const char *key) {
    if (!key) return -1;
    for (int i = 0; i < IOSMUX_CACHE_SLOTS; i++) {
        if (g_cache_slots[i].in_use && g_cache_slots[i].key && strcmp(g_cache_slots[i].key, key) == 0) {
            return i;
        }
    }
    return -1;
}

int64_t iosmux_cache_get_len(const char *key, int64_t ttl_ns) {
    pthread_mutex_lock(&g_cache_mu);
    int idx = find_cache_slot_locked(key);
    if (idx < 0) {
        pthread_mutex_unlock(&g_cache_mu);
        return -1;
    }
    if (ttl_ns > 0) {
        int64_t now = iosmux_clock_monotonic_ns();
        if (now < g_cache_slots[idx].stored_ns || (now - g_cache_slots[idx].stored_ns) >= ttl_ns) {
            pthread_mutex_unlock(&g_cache_mu);
            return -1;
        }
    }
    int64_t res = (int64_t)g_cache_slots[idx].val_len;
    pthread_mutex_unlock(&g_cache_mu);
    return res;
}

int64_t iosmux_cache_get_copy(const char *key, int64_t ttl_ns, uint8_t *dst, size_t dst_len) {
    pthread_mutex_lock(&g_cache_mu);
    int idx = find_cache_slot_locked(key);
    if (idx < 0) {
        pthread_mutex_unlock(&g_cache_mu);
        return -1;
    }
    if (ttl_ns > 0) {
        int64_t now = iosmux_clock_monotonic_ns();
        if (now < g_cache_slots[idx].stored_ns || (now - g_cache_slots[idx].stored_ns) >= ttl_ns) {
            pthread_mutex_unlock(&g_cache_mu);
            return -1;
        }
    }
    size_t n = g_cache_slots[idx].val_len;
    if (n > dst_len) n = dst_len;
    if (n > 0 && dst && g_cache_slots[idx].val) {
        memcpy(dst, g_cache_slots[idx].val, n);
    }
    pthread_mutex_unlock(&g_cache_mu);
    return (int64_t)n;
}

int32_t iosmux_cache_put(const char *key, const uint8_t *val, size_t val_len) {
    if (!key) return -1;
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
    pthread_mutex_lock(&g_cache_mu);
    int idx = find_cache_slot_locked(key);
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
    free(g_cache_slots[idx].key);
    free(g_cache_slots[idx].val);
    g_cache_slots[idx].key = kdup;
    g_cache_slots[idx].val = vdup;
    g_cache_slots[idx].val_len = val_len;
    g_cache_slots[idx].stored_ns = iosmux_clock_monotonic_ns();
    g_cache_slots[idx].in_use = 1;
    pthread_mutex_unlock(&g_cache_mu);
    return 0;
}

void iosmux_cache_del(const char *key) {
    pthread_mutex_lock(&g_cache_mu);
    int idx = find_cache_slot_locked(key);
    if (idx >= 0) {
        free(g_cache_slots[idx].key);
        free(g_cache_slots[idx].val);
        g_cache_slots[idx].key = NULL;
        g_cache_slots[idx].val = NULL;
        g_cache_slots[idx].val_len = 0;
        g_cache_slots[idx].stored_ns = 0;
        g_cache_slots[idx].in_use = 0;
    }
    pthread_mutex_unlock(&g_cache_mu);
}

/* =========================================================================
 * Per-Key Single-Flight Mutexes & Non-Blocking Socket Disconnect Poll
 * ========================================================================= */

#define IOSMUX_KEY_LOCK_SLOTS 64

typedef struct {
    char *key;
    pthread_mutex_t mu;
    int32_t in_use;
} IosmuxKeyLockSlot;

static pthread_mutex_t g_key_lock_table_mu = PTHREAD_MUTEX_INITIALIZER;
static IosmuxKeyLockSlot g_key_locks[IOSMUX_KEY_LOCK_SLOTS];
static pthread_once_t g_key_locks_once = PTHREAD_ONCE_INIT;

static void iosmux_key_locks_init_fn(void) {
    for (int i = 0; i < IOSMUX_KEY_LOCK_SLOTS; i++) {
        pthread_mutex_init(&g_key_locks[i].mu, NULL);
        g_key_locks[i].key = NULL;
        g_key_locks[i].in_use = 0;
    }
}

static uint32_t iosmux_fnv1a_32(const char *s) {
    uint32_t h = 2166136261u;
    while (s && *s) {
        h ^= (uint8_t)*s++;
        h *= 16777619u;
    }
    return h;
}

int32_t iosmux_key_lock(const char *key) {
    if (!key) return -1;
    (void)pthread_once(&g_key_locks_once, iosmux_key_locks_init_fn);
    pthread_mutex_lock(&g_key_lock_table_mu);
    int slot = -1;
    for (int i = 0; i < IOSMUX_KEY_LOCK_SLOTS; i++) {
        if (g_key_locks[i].in_use && g_key_locks[i].key && strcmp(g_key_locks[i].key, key) == 0) {
            slot = i;
            break;
        }
    }
    if (slot < 0) {
        for (int i = 0; i < IOSMUX_KEY_LOCK_SLOTS; i++) {
            if (!g_key_locks[i].in_use) {
                char *dup = strdup(key);
                if (dup) {
                    g_key_locks[i].key = dup;
                    g_key_locks[i].in_use = 1;
                    slot = i;
                }
                break;
            }
        }
    }
    if (slot < 0) {
        slot = (int)(iosmux_fnv1a_32(key) % IOSMUX_KEY_LOCK_SLOTS);
    }
    pthread_mutex_unlock(&g_key_lock_table_mu);
    pthread_mutex_lock(&g_key_locks[slot].mu);
    return (int32_t)slot;
}

void iosmux_key_unlock(int32_t slot) {
    if (slot < 0 || slot >= IOSMUX_KEY_LOCK_SLOTS) return;
    pthread_mutex_unlock(&g_key_locks[slot].mu);
}

/* Wait up to timeout_ms for either client disconnect (returns 1) or timeout (returns 0). */
int32_t iosmux_fd_poll_disconnect(int32_t fd, int32_t timeout_ms) {
    if (fd < 0) return 1;
    struct pollfd pfd;
    pfd.fd = fd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    int rc = poll(&pfd, 1, timeout_ms < 0 ? 0 : timeout_ms);
    if (rc == 0) return 0;
    if (rc < 0) {
        if (errno == EINTR) return 0;
        return 1;
    }
    if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) return 1;
    if (pfd.revents & POLLIN) {
        uint8_t drain[64];
        ssize_t n = recv(fd, drain, sizeof(drain), MSG_DONTWAIT);
        if (n == 0) return 1;
        if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) return 1;
    }
    return 0;
}

/* =========================================================================
 * Fast Streaming RGB24 PNG Codec (zlib) & Single-Pass/In-Place Visual Diff
 * ========================================================================= */

typedef struct {
    uint32_t w;
    uint32_t h;
    uint8_t *data;
    size_t len;
} IosmuxImgBuf;

static inline uint32_t rd_u32_be(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |  (uint32_t)p[3];
}

static inline void wr_u32_be(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v & 0xFFU);
}

static inline uint32_t rd_u32_le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline void wr_u64_le(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) {
        p[i] = (uint8_t)((v >> (i * 8)) & 0xFFULL);
    }
}

static inline uint8_t paeth_pred(int a, int b, int c) {
    int p = a + b - c;
    int pa = p - a; if (pa < 0) pa = -pa;
    int pb = p - b; if (pb < 0) pb = -pb;
    int pc = p - c; if (pc < 0) pc = -pc;
    if (pa <= pb && pa <= pc) return (uint8_t)a;
    if (pb <= pc) return (uint8_t)b;
    return (uint8_t)c;
}

static int png_unfilter_row(uint8_t ftype, uint8_t *cur, const uint8_t *prev, size_t row_bytes, size_t bpp) {
    switch (ftype) {
        case 0:
            return 0;
        case 1:
            for (size_t i = bpp; i < row_bytes; i++) {
                cur[i] = (uint8_t)(cur[i] + cur[i - bpp]);
            }
            return 0;
        case 2:
            for (size_t i = 0; i < row_bytes; i++) {
                cur[i] = (uint8_t)(cur[i] + prev[i]);
            }
            return 0;
        case 3:
            for (size_t i = 0; i < bpp && i < row_bytes; i++) {
                cur[i] = (uint8_t)(cur[i] + (prev[i] >> 1));
            }
            for (size_t i = bpp; i < row_bytes; i++) {
                cur[i] = (uint8_t)(cur[i] + (((unsigned)cur[i - bpp] + (unsigned)prev[i]) >> 1));
            }
            return 0;
        case 4:
            for (size_t i = 0; i < bpp && i < row_bytes; i++) {
                cur[i] = (uint8_t)(cur[i] + paeth_pred(0, prev[i], 0));
            }
            for (size_t i = bpp; i < row_bytes; i++) {
                cur[i] = (uint8_t)(cur[i] + paeth_pred(cur[i - bpp], prev[i], prev[i - bpp]));
            }
            return 0;
        default:
            return -1;
    }
}

static void png_row_to_rgb24(
    uint8_t color_type,
    uint32_t w,
    const uint8_t *src,
    const uint8_t *plte,
    uint32_t plte_entries,
    uint8_t *dst
) {
    if (color_type == 2) {
        memcpy(dst, src, (size_t)w * 3);
    } else if (color_type == 6) {
        for (uint32_t x = 0; x < w; x++) {
            dst[x * 3]     = src[x * 4];
            dst[x * 3 + 1] = src[x * 4 + 1];
            dst[x * 3 + 2] = src[x * 4 + 2];
        }
    } else if (color_type == 0) {
        for (uint32_t x = 0; x < w; x++) {
            uint8_t g = src[x];
            dst[x * 3] = g; dst[x * 3 + 1] = g; dst[x * 3 + 2] = g;
        }
    } else if (color_type == 4) {
        for (uint32_t x = 0; x < w; x++) {
            uint8_t g = src[x * 2];
            dst[x * 3] = g; dst[x * 3 + 1] = g; dst[x * 3 + 2] = g;
        }
    } else if (color_type == 3) {
        for (uint32_t x = 0; x < w; x++) {
            uint32_t idx = src[x];
            if (idx < plte_entries) {
                dst[x * 3]     = plte[idx * 3];
                dst[x * 3 + 1] = plte[idx * 3 + 1];
                dst[x * 3 + 2] = plte[idx * 3 + 2];
            } else {
                dst[x * 3] = 0; dst[x * 3 + 1] = 0; dst[x * 3 + 2] = 0;
            }
        }
    }
}

/* Probe PNG IHDR for fast 8-bit non-interlaced RGB24 decode support.
 * Writes little-endian (w, h) into out_dims[8] and returns 0 if supported, -1 otherwise. */
int32_t iosmux_png_probe_rgb(const uint8_t *data, size_t len, uint8_t *out_dims, size_t out_dims_len) {
    static const uint8_t PNG_SIG[8] = {137, 80, 78, 71, 13, 10, 26, 10};
    if (!data || !out_dims || out_dims_len < 8 || len < 33) return -1;
    if (memcmp(data, PNG_SIG, 8) != 0) return -1;
    uint32_t clen = rd_u32_be(data + 8);
    if (clen != 13 || memcmp(data + 12, "IHDR", 4) != 0) return -1;
    const uint8_t *cdata = data + 16;
    uint32_t w = rd_u32_be(cdata);
    uint32_t h = rd_u32_be(cdata + 4);
    uint8_t bit_depth = cdata[8];
    uint8_t color_type = cdata[9];
    uint8_t comp = cdata[10];
    uint8_t filt = cdata[11];
    uint8_t interlace = cdata[12];
    if (w == 0 || h == 0 || w > 16384 || h > 16384) return -1;
    if ((uint64_t)w * (uint64_t)h > 67108864ULL) return -1;
    if (bit_depth != 8 || comp != 0 || filt != 0 || interlace != 0) return -1;
    if (color_type != 0 && color_type != 2 && color_type != 3 && color_type != 4 && color_type != 6) return -1;
    out_dims[0] = (uint8_t)(w & 0xFFU);
    out_dims[1] = (uint8_t)((w >> 8) & 0xFFU);
    out_dims[2] = (uint8_t)((w >> 16) & 0xFFU);
    out_dims[3] = (uint8_t)((w >> 24) & 0xFFU);
    out_dims[4] = (uint8_t)(h & 0xFFU);
    out_dims[5] = (uint8_t)((h >> 8) & 0xFFU);
    out_dims[6] = (uint8_t)((h >> 16) & 0xFFU);
    out_dims[7] = (uint8_t)((h >> 24) & 0xFFU);
    return 0;
}

/* Streaming row-by-row 8-bit non-interlaced PNG -> RGB24 decoder directly into caller buffer.
 * Returns 0 on success, -1 to signal fallback to Blood image.decode. */
int32_t iosmux_png_decode_rgb_into(const uint8_t *data, size_t len, uint8_t *out_rgb, size_t out_len) {
    static const uint8_t PNG_SIG[8] = {137, 80, 78, 71, 13, 10, 26, 10};
    if (!data || !out_rgb || len < 33 || memcmp(data, PNG_SIG, 8) != 0) return -1;

    uint32_t w = 0, h = 0;
    uint8_t bit_depth = 0, color_type = 0;
    int got_ihdr = 0;
    uint8_t plte[768];
    uint32_t plte_entries = 0;

    z_stream zs;
    memset(&zs, 0, sizeof(zs));
    int zs_init = 0;
    int zs_done = 0;

    uint8_t *prev_row = NULL;
    uint8_t *cur_row = NULL;
    size_t row_bytes = 0;
    size_t bpp = 0;
    size_t scanline_bytes = 0;
    size_t scan_fill = 0;
    uint32_t row_y = 0;

    size_t pos = 8;
    while (pos + 12 <= len) {
        uint32_t clen = rd_u32_be(data + pos);
        const uint8_t *ctype = data + pos + 4;
        if (clen > len - pos - 12) goto fail;
        const uint8_t *cdata = data + pos + 8;
        pos += 12 + (size_t)clen;

        if (memcmp(ctype, "IHDR", 4) == 0) {
            if (got_ihdr || clen != 13) goto fail;
            w = rd_u32_be(cdata);
            h = rd_u32_be(cdata + 4);
            bit_depth = cdata[8];
            color_type = cdata[9];
            uint8_t comp = cdata[10];
            uint8_t filt = cdata[11];
            uint8_t interlace = cdata[12];
            if (w == 0 || h == 0 || w > 16384 || h > 16384) goto fail;
            if ((uint64_t)w * (uint64_t)h > 67108864ULL) goto fail;
            if (out_len < (size_t)w * (size_t)h * 3) goto fail;
            if (bit_depth != 8 || comp != 0 || filt != 0 || interlace != 0) goto fail;
            switch (color_type) {
                case 0: bpp = 1; break;
                case 2: bpp = 3; break;
                case 3: bpp = 1; break;
                case 4: bpp = 2; break;
                case 6: bpp = 4; break;
                default: goto fail;
            }
            row_bytes = (size_t)w * bpp;
            scanline_bytes = 1 + row_bytes;
            got_ihdr = 1;
        } else if (memcmp(ctype, "PLTE", 4) == 0) {
            if (!got_ihdr || (clen % 3) != 0 || clen > 768) goto fail;
            memcpy(plte, cdata, clen);
            plte_entries = clen / 3;
        } else if (memcmp(ctype, "IDAT", 4) == 0) {
            if (!got_ihdr) goto fail;
            if (color_type == 3 && plte_entries == 0) goto fail;
            if (!zs_init) {
                prev_row = (uint8_t *)calloc(row_bytes, 1);
                cur_row = (uint8_t *)malloc(scanline_bytes);
                if (!prev_row || !cur_row) goto fail;
                if (inflateInit(&zs) != Z_OK) goto fail;
                zs_init = 1;
            }
            if (zs_done || clen == 0) continue;
            zs.next_in = (Bytef *)cdata;
            zs.avail_in = (uInt)clen;
            while (zs.avail_in > 0 && !zs_done) {
                if (row_y >= h) {
                    uint8_t scratch[64];
                    zs.next_out = scratch;
                    zs.avail_out = sizeof(scratch);
                    int rc = inflate(&zs, Z_NO_FLUSH);
                    if (rc == Z_STREAM_END) { zs_done = 1; break; }
                    if (rc != Z_OK && rc != Z_BUF_ERROR) goto fail;
                    if (zs.avail_out == sizeof(scratch)) break;
                    continue;
                }
                zs.next_out = cur_row + scan_fill;
                zs.avail_out = (uInt)(scanline_bytes - scan_fill);
                int rc = inflate(&zs, Z_NO_FLUSH);
                if (rc != Z_OK && rc != Z_STREAM_END && rc != Z_BUF_ERROR) goto fail;
                scan_fill = scanline_bytes - (size_t)zs.avail_out;
                if (scan_fill == scanline_bytes) {
                    if (png_unfilter_row(cur_row[0], cur_row + 1, prev_row, row_bytes, bpp) != 0) goto fail;
                    png_row_to_rgb24(color_type, w, cur_row + 1, plte, plte_entries, out_rgb + (size_t)row_y * (size_t)w * 3);
                    memcpy(prev_row, cur_row + 1, row_bytes);
                    scan_fill = 0;
                    row_y++;
                }
                if (rc == Z_STREAM_END) {
                    zs_done = 1;
                    break;
                }
                if (rc == Z_BUF_ERROR && zs.avail_in == 0) break;
            }
        } else if (memcmp(ctype, "IEND", 4) == 0) {
            break;
        }
    }

    if (!got_ihdr || !zs_init || row_y != h) goto fail;
    inflateEnd(&zs);
    free(prev_row);
    free(cur_row);
    return 0;

fail:
    if (zs_init) inflateEnd(&zs);
    free(prev_row);
    free(cur_row);
    return -1;
}

static int imgbuf_ensure(IosmuxBuf *b, size_t add) {
    if (b->len + add <= b->cap) return 0;
    size_t nc = b->cap ? b->cap * 2 : 8192;
    while (nc < b->len + add) nc *= 2;
    uint8_t *np = (uint8_t *)realloc(b->data, nc);
    if (!np) return -1;
    b->data = np;
    b->cap = nc;
    return 0;
}

static int imgbuf_append(IosmuxBuf *b, const void *src, size_t n) {
    if (imgbuf_ensure(b, n) != 0) return -1;
    memcpy(b->data + b->len, src, n);
    b->len += n;
    return 0;
}

/* Fast streaming RGB24 PNG encoder (color_type=2, zero RGBA expansion, zlib level 1). */
uint64_t iosmux_png_encode_rgb(uint32_t w, uint32_t h, const uint8_t *rgb, size_t rgb_len) {
    static const uint8_t PNG_SIG[8] = {137, 80, 78, 71, 13, 10, 26, 10};
    static const uint8_t IEND_CHUNK[12] = {0, 0, 0, 0, 'I', 'E', 'N', 'D', 0xAE, 0x42, 0x60, 0x82};
    if (!rgb || w == 0 || h == 0 || w > 16384 || h > 16384) return 0;
    uint64_t expected = (uint64_t)w * (uint64_t)h * 3ULL;
    if (expected > 256ULL * 1024ULL * 1024ULL || rgb_len < (size_t)expected) return 0;

    size_t row_bytes = (size_t)w * 3;
    uint8_t *fbuf = (uint8_t *)malloc(1 + row_bytes);
    if (!fbuf) return 0;

    IosmuxBuf out = {NULL, 0, 0};
    size_t init_cap = rgb_len / 8 + 4096;
    if (init_cap < 4096) init_cap = 4096;
    if (init_cap > 4ULL * 1024ULL * 1024ULL) init_cap = 4ULL * 1024ULL * 1024ULL;
    out.data = (uint8_t *)malloc(init_cap);
    if (!out.data) { free(fbuf); return 0; }
    out.cap = init_cap;

    z_stream zs;
    memset(&zs, 0, sizeof(zs));
    int zs_init = 0;

    /* PNG signature + IHDR chunk (25 bytes) */
    uint8_t ihdr[25];
    wr_u32_be(ihdr, 13);
    memcpy(ihdr + 4, "IHDR", 4);
    wr_u32_be(ihdr + 8, w);
    wr_u32_be(ihdr + 12, h);
    ihdr[16] = 8; /* bit depth */
    ihdr[17] = 2; /* truecolor RGB24 */
    ihdr[18] = 0; /* deflate */
    ihdr[19] = 0; /* adaptive filter */
    ihdr[20] = 0; /* non-interlaced */
    uLong ihdr_crc = crc32(0L, ihdr + 4, 17);
    wr_u32_be(ihdr + 21, (uint32_t)ihdr_crc);

    if (imgbuf_append(&out, PNG_SIG, 8) != 0) goto fail;
    if (imgbuf_append(&out, ihdr, 25) != 0) goto fail;

    /* Reserve IDAT length (4) + "IDAT" (4) */
    size_t idat_hdr_pos = out.len;
    uint8_t idat_hdr[8] = {0, 0, 0, 0, 'I', 'D', 'A', 'T'};
    if (imgbuf_append(&out, idat_hdr, 8) != 0) goto fail;

    if (deflateInit2(&zs, 1, Z_DEFLATED, 15, 8, Z_DEFAULT_STRATEGY) != Z_OK) goto fail;
    zs_init = 1;

    for (uint32_t y = 0; y < h; y++) {
        const uint8_t *row = rgb + (size_t)y * row_bytes;
        if (y > 0 && memcmp(row, row - row_bytes, row_bytes) == 0) {
            fbuf[0] = 2; /* Up filter -> all-zero scanline */
            memset(fbuf + 1, 0, row_bytes);
        } else {
            fbuf[0] = 1; /* Sub filter */
            fbuf[1] = row[0];
            fbuf[2] = row[1];
            fbuf[3] = row[2];
            for (size_t i = 3; i < row_bytes; i++) {
                fbuf[1 + i] = (uint8_t)(row[i] - row[i - 3]);
            }
        }
        zs.next_in = fbuf;
        zs.avail_in = (uInt)(1 + row_bytes);
        int flush = (y + 1 == h) ? Z_FINISH : Z_NO_FLUSH;
        for (;;) {
            if (imgbuf_ensure(&out, 16384) != 0) goto fail;
            zs.next_out = out.data + out.len;
            size_t avail = out.cap - out.len;
            if (avail > 0x40000000ULL) avail = 0x40000000ULL;
            zs.avail_out = (uInt)avail;
            int rc = deflate(&zs, flush);
            if (rc == Z_STREAM_ERROR) goto fail;
            out.len += avail - (size_t)zs.avail_out;
            if (flush == Z_FINISH) {
                if (rc == Z_STREAM_END) break;
            } else {
                if (zs.avail_in == 0 && zs.avail_out > 0) break;
            }
        }
    }

    deflateEnd(&zs);
    zs_init = 0;
    free(fbuf);
    fbuf = NULL;

    size_t idat_data_len = out.len - (idat_hdr_pos + 8);
    if (idat_data_len > 0x7FFFFFFFULL) goto fail;
    wr_u32_be(out.data + idat_hdr_pos, (uint32_t)idat_data_len);
    uLong idat_crc = crc32(0L, out.data + idat_hdr_pos + 4, (uInt)(4 + idat_data_len));
    uint8_t crc_be[4];
    wr_u32_be(crc_be, (uint32_t)idat_crc);
    if (imgbuf_append(&out, crc_be, 4) != 0) goto fail;
    if (imgbuf_append(&out, IEND_CHUNK, 12) != 0) goto fail;

    IosmuxImgBuf *res = (IosmuxImgBuf *)malloc(sizeof(IosmuxImgBuf));
    if (!res) goto fail;
    res->w = w;
    res->h = h;
    res->data = out.data;
    res->len = out.len;
    return (uint64_t)(uintptr_t)res;

fail:
    if (zs_init) deflateEnd(&zs);
    free(fbuf);
    free(out.data);
    return 0;
}

uint32_t iosmux_img_buf_w(uint64_t handle) {
    if (!handle) return 0;
    return ((IosmuxImgBuf *)(uintptr_t)handle)->w;
}

uint32_t iosmux_img_buf_h(uint64_t handle) {
    if (!handle) return 0;
    return ((IosmuxImgBuf *)(uintptr_t)handle)->h;
}

uint64_t iosmux_img_buf_len(uint64_t handle) {
    if (!handle) return 0;
    return (uint64_t)((IosmuxImgBuf *)(uintptr_t)handle)->len;
}

uint64_t iosmux_img_buf_copy(uint64_t handle, uint8_t *dst, size_t dst_len) {
    if (!handle || !dst) return 0;
    IosmuxImgBuf *b = (IosmuxImgBuf *)(uintptr_t)handle;
    size_t n = b->len < dst_len ? b->len : dst_len;
    if (n > 0) memcpy(dst, b->data, n);
    return (uint64_t)n;
}

void iosmux_img_buf_free(uint64_t handle) {
    if (!handle) return;
    IosmuxImgBuf *b = (IosmuxImgBuf *)(uintptr_t)handle;
    free(b->data);
    free(b);
}

typedef struct {
    uint32_t x, y, x1, y1;
} IosmuxMaskRect;

static int32_t compare_rgb_core(
    const uint8_t *base_rgb, size_t base_len, uint32_t bw, uint32_t bh,
    const uint8_t *cur_rgb,  size_t cur_len,  uint32_t cw, uint32_t ch,
    uint8_t tolerance,
    uint32_t status_bar_h,
    const uint8_t *masks_bytes, size_t masks_len,
    int32_t render_overlay,
    uint8_t *out_diff_rgb, size_t out_diff_len,
    uint8_t *out_stats_bytes, size_t out_stats_len
) {
    if (!base_rgb || !cur_rgb || !out_stats_bytes || out_stats_len < 64) return -EINVAL;
    uint32_t w = bw < cw ? bw : cw;
    uint32_t h = bh < ch ? bh : ch;
    if (w == 0 || h == 0) {
        memset(out_stats_bytes, 0, 64);
        return 0;
    }
    size_t ow = (size_t)w;
    size_t oh = (size_t)h;
    if (render_overlay) {
        if (!out_diff_rgb || out_diff_len < ow * oh * 3) return -EINVAL;
    }

    size_t mask_count = masks_bytes ? (masks_len / 16) : 0;
    IosmuxMaskRect stack_masks[32];
    IosmuxMaskRect *masks = stack_masks;
    if (mask_count > 32) {
        masks = (IosmuxMaskRect *)malloc(mask_count * sizeof(IosmuxMaskRect));
        if (!masks) return -ENOMEM;
    }
    for (size_t i = 0; i < mask_count; i++) {
        const uint8_t *mp = masks_bytes + i * 16;
        uint32_t mx = rd_u32_le(mp);
        uint32_t my = rd_u32_le(mp + 4);
        uint32_t mw = rd_u32_le(mp + 8);
        uint32_t mh = rd_u32_le(mp + 12);
        masks[i].x = mx;
        masks[i].y = my;
        uint64_t x1 = (uint64_t)mx + (uint64_t)mw;
        uint64_t y1 = (uint64_t)my + (uint64_t)mh;
        masks[i].x1 = x1 > 0xFFFFFFFFULL ? 0xFFFFFFFFU : (uint32_t)x1;
        masks[i].y1 = y1 > 0xFFFFFFFFULL ? 0xFFFFFFFFU : (uint32_t)y1;
    }

    uint64_t compared_pixels = 0;
    uint64_t changed_pixels = 0;
    uint64_t l1_sum = 0;
    uint8_t max_ch_diff = 0;
    uint32_t min_x = 0xFFFFFFFFU, min_y = 0xFFFFFFFFU, max_x = 0, max_y = 0;

    size_t b_stride = (size_t)bw * 3;
    size_t c_stride = (size_t)cw * 3;
    size_t o_stride = ow * 3;
    int full_bounds_ok = (base_len >= (size_t)h * b_stride && cur_len >= (size_t)h * c_stride);

    for (uint32_t y = 0; y < h; y++) {
        size_t b_row = (size_t)y * b_stride;
        size_t c_row = (size_t)y * c_stride;
        size_t o_row = (size_t)y * o_stride;
        int in_status_bar = (y < status_bar_h);

        if (full_bounds_ok && in_status_bar) {
            if (render_overlay) {
                const uint8_t *bp = base_rgb + b_row;
                uint8_t *op = out_diff_rgb + o_row;
                for (uint32_t x = 0; x < w; x++) {
                    uint32_t br = bp[0], bg = bp[1], bb = bp[2];
                    uint32_t g = (77U * br + 150U * bg + 29U * bb) >> 9;
                    op[0] = (uint8_t)g;
                    op[1] = (uint8_t)g;
                    op[2] = (uint8_t)(g + 16U > 255U ? 255U : g + 16U);
                    bp += 3;
                    op += 3;
                }
            }
            continue;
        }

        if (full_bounds_ok && mask_count == 0) {
            const uint8_t *bp = base_rgb + b_row;
            const uint8_t *cp = cur_rgb + c_row;
            uint8_t *op = render_overlay ? (out_diff_rgb + o_row) : NULL;
            compared_pixels += (uint64_t)w;
            for (uint32_t x = 0; x < w; x++) {
                uint8_t br = bp[0], bg = bp[1], bb = bp[2];
                uint8_t cr = cp[0], cg = cp[1], cb = cp[2];
                bp += 3; cp += 3;

                uint8_t dr = br >= cr ? (uint8_t)(br - cr) : (uint8_t)(cr - br);
                uint8_t dg = bg >= cg ? (uint8_t)(bg - cg) : (uint8_t)(cg - bg);
                uint8_t db = bb >= cb ? (uint8_t)(bb - cb) : (uint8_t)(cb - bb);
                uint8_t ch_max = dr > dg ? dr : dg;
                if (db > ch_max) ch_max = db;
                l1_sum += (uint64_t)((unsigned)dr + (unsigned)dg + (unsigned)db) / 3ULL;
                if (ch_max > max_ch_diff) max_ch_diff = ch_max;

                if (ch_max > tolerance) {
                    changed_pixels++;
                    if (x < min_x) min_x = x;
                    if (y < min_y) min_y = y;
                    if (x > max_x) max_x = x;
                    if (y > max_y) max_y = y;
                    if (op) {
                        uint32_t boost = (uint32_t)ch_max + 80U;
                        op[0] = 255;
                        op[1] = 24;
                        op[2] = (uint8_t)(boost > 255U ? 255U : boost);
                        op += 3;
                    }
                } else if (op) {
                    uint32_t g = (((77U * (uint32_t)br + 150U * (uint32_t)bg + 29U * (uint32_t)bb) >> 8) * 3U) / 5U;
                    op[0] = (uint8_t)g;
                    op[1] = (uint8_t)g;
                    op[2] = (uint8_t)g;
                    op += 3;
                }
            }
        } else {
            for (uint32_t x = 0; x < w; x++) {
                size_t bx = b_row + (size_t)x * 3;
                size_t cx = c_row + (size_t)x * 3;
                if (bx + 2 >= base_len || cx + 2 >= cur_len) continue;
                uint8_t br = base_rgb[bx], bg = base_rgb[bx + 1], bb = base_rgb[bx + 2];
                uint8_t cr = cur_rgb[cx],  cg = cur_rgb[cx + 1],  cb = cur_rgb[cx + 2];

                int masked = in_status_bar;
                if (!masked) {
                    for (size_t m = 0; m < mask_count; m++) {
                        if (x >= masks[m].x && x < masks[m].x1 && y >= masks[m].y && y < masks[m].y1) {
                            masked = 1;
                            break;
                        }
                    }
                }
                if (masked) {
                    if (render_overlay) {
                        size_t ox = o_row + (size_t)x * 3;
                        uint32_t g = (77U * (uint32_t)br + 150U * (uint32_t)bg + 29U * (uint32_t)bb) >> 9;
                        out_diff_rgb[ox]     = (uint8_t)g;
                        out_diff_rgb[ox + 1] = (uint8_t)g;
                        out_diff_rgb[ox + 2] = (uint8_t)(g + 16U > 255U ? 255U : g + 16U);
                    }
                    continue;
                }
                compared_pixels++;
                uint8_t dr = br >= cr ? (uint8_t)(br - cr) : (uint8_t)(cr - br);
                uint8_t dg = bg >= cg ? (uint8_t)(bg - cg) : (uint8_t)(cg - bg);
                uint8_t db = bb >= cb ? (uint8_t)(bb - cb) : (uint8_t)(cb - bb);
                uint8_t ch_max = dr > dg ? dr : dg;
                if (db > ch_max) ch_max = db;
                l1_sum += (uint64_t)((unsigned)dr + (unsigned)dg + (unsigned)db) / 3ULL;
                if (ch_max > max_ch_diff) max_ch_diff = ch_max;

                if (ch_max > tolerance) {
                    changed_pixels++;
                    if (x < min_x) min_x = x;
                    if (y < min_y) min_y = y;
                    if (x > max_x) max_x = x;
                    if (y > max_y) max_y = y;
                    if (render_overlay) {
                        size_t ox = o_row + (size_t)x * 3;
                        uint32_t boost = (uint32_t)ch_max + 80U;
                        out_diff_rgb[ox]     = 255;
                        out_diff_rgb[ox + 1] = 24;
                        out_diff_rgb[ox + 2] = (uint8_t)(boost > 255U ? 255U : boost);
                    }
                } else if (render_overlay) {
                    size_t ox = o_row + (size_t)x * 3;
                    uint32_t g = (((77U * (uint32_t)br + 150U * (uint32_t)bg + 29U * (uint32_t)bb) >> 8) * 3U) / 5U;
                    out_diff_rgb[ox]     = (uint8_t)g;
                    out_diff_rgb[ox + 1] = (uint8_t)g;
                    out_diff_rgb[ox + 2] = (uint8_t)g;
                }
            }
        }
    }

    if (render_overlay && changed_pixels > 0) {
        size_t x0 = min_x >= 2 ? (size_t)(min_x - 2) : 0;
        size_t y0 = min_y >= 2 ? (size_t)(min_y - 2) : 0;
        size_t rx = (size_t)max_x + 2;
        size_t ry = (size_t)max_y + 2;
        size_t x1 = rx < ow ? rx : (ow - 1);
        size_t y1 = ry < oh ? ry : (oh - 1);
        for (size_t t = 0; t < 2; t++) {
            size_t yt = (y0 + t < oh) ? (y0 + t) : (oh - 1);
            size_t yb = (y1 >= t) ? (y1 - t) : 0;
            for (size_t x = x0; x <= x1; x++) {
                size_t o1 = (yt * ow + x) * 3;
                out_diff_rgb[o1] = 0; out_diff_rgb[o1 + 1] = 230; out_diff_rgb[o1 + 2] = 255;
                size_t o2 = (yb * ow + x) * 3;
                out_diff_rgb[o2] = 0; out_diff_rgb[o2 + 1] = 230; out_diff_rgb[o2 + 2] = 255;
            }
            size_t xl = (x0 + t < ow) ? (x0 + t) : (ow - 1);
            size_t xr = (x1 >= t) ? (x1 - t) : 0;
            for (size_t y = y0; y <= y1; y++) {
                size_t o1 = (y * ow + xl) * 3;
                out_diff_rgb[o1] = 0; out_diff_rgb[o1 + 1] = 230; out_diff_rgb[o1 + 2] = 255;
                size_t o2 = (y * ow + xr) * 3;
                out_diff_rgb[o2] = 0; out_diff_rgb[o2 + 1] = 230; out_diff_rgb[o2 + 2] = 255;
            }
        }
    }

    if (masks != stack_masks) free(masks);

    wr_u64_le(out_stats_bytes + 0,  compared_pixels);
    wr_u64_le(out_stats_bytes + 8,  changed_pixels);
    wr_u64_le(out_stats_bytes + 16, l1_sum);
    wr_u64_le(out_stats_bytes + 24, (uint64_t)max_ch_diff);
    wr_u64_le(out_stats_bytes + 32, (uint64_t)min_x);
    wr_u64_le(out_stats_bytes + 40, (uint64_t)min_y);
    wr_u64_le(out_stats_bytes + 48, (uint64_t)max_x);
    wr_u64_le(out_stats_bytes + 56, (uint64_t)max_y);
    return 0;
}

int32_t iosmux_compare_rgb(
    const uint8_t *base_rgb, size_t base_len, uint32_t bw, uint32_t bh,
    const uint8_t *cur_rgb,  size_t cur_len,  uint32_t cw, uint32_t ch,
    uint8_t tolerance,
    uint32_t status_bar_h,
    const uint8_t *masks_bytes, size_t masks_len,
    int32_t render_overlay,
    uint8_t *out_diff_rgb, size_t out_diff_len,
    uint8_t *out_stats_bytes, size_t out_stats_len
) {
    return compare_rgb_core(
        base_rgb, base_len, bw, bh,
        cur_rgb, cur_len, cw, ch,
        tolerance, status_bar_h,
        masks_bytes, masks_len,
        render_overlay,
        out_diff_rgb, out_diff_len,
        out_stats_bytes, out_stats_len
    );
}

int32_t iosmux_compare_rgb_inplace(
    uint8_t *base_and_out_rgb, size_t base_len, uint32_t w, uint32_t h,
    const uint8_t *cur_rgb, size_t cur_len,
    uint8_t tolerance,
    uint32_t status_bar_h,
    const uint8_t *masks_bytes, size_t masks_len,
    int32_t render_overlay,
    uint8_t *out_stats_bytes, size_t out_stats_len
) {
    return compare_rgb_core(
        base_and_out_rgb, base_len, w, h,
        cur_rgb, cur_len, w, h,
        tolerance, status_bar_h,
        masks_bytes, masks_len,
        render_overlay,
        render_overlay ? base_and_out_rgb : NULL,
        render_overlay ? base_len : 0,
        out_stats_bytes, out_stats_len
    );
}

/* =========================================================================
 * RFC 1952 Gzip Compress & Decompress (zlib, reusing IosmuxImgBuf handles)
 * ========================================================================= */

uint64_t iosmux_gzip_compress(const uint8_t *src, size_t src_len) {
    if (!src && src_len > 0) return 0;
    z_stream zs;
    memset(&zs, 0, sizeof(zs));
    if (deflateInit2(&zs, Z_DEFAULT_COMPRESSION, Z_DEFLATED, 15 + 16, 8, Z_DEFAULT_STRATEGY) != Z_OK) {
        return 0;
    }

    IosmuxBuf out = {NULL, 0, 0};
    size_t init_cap = (src_len / 2) + 256;
    if (init_cap < 256) init_cap = 256;
    out.data = (uint8_t *)malloc(init_cap);
    if (!out.data) {
        deflateEnd(&zs);
        return 0;
    }
    out.cap = init_cap;

    zs.next_in = (Bytef *)(src ? src : (const uint8_t *)"");
    size_t remaining_in = src_len;
    for (;;) {
        uInt chunk_in = remaining_in > 0x40000000ULL ? (uInt)0x40000000U : (uInt)remaining_in;
        zs.avail_in = chunk_in;
        remaining_in -= (size_t)chunk_in;
        int flush = (remaining_in == 0) ? Z_FINISH : Z_NO_FLUSH;

        for (;;) {
            if (imgbuf_ensure(&out, 16384) != 0) goto fail;
            zs.next_out = out.data + out.len;
            size_t avail = out.cap - out.len;
            if (avail > 0x40000000ULL) avail = 0x40000000ULL;
            zs.avail_out = (uInt)avail;
            int rc = deflate(&zs, flush);
            if (rc == Z_STREAM_ERROR) goto fail;
            out.len += avail - (size_t)zs.avail_out;
            if (flush == Z_FINISH) {
                if (rc == Z_STREAM_END) break;
            } else {
                if (zs.avail_in == 0 && zs.avail_out > 0) break;
            }
        }
        if (flush == Z_FINISH) break;
    }

    deflateEnd(&zs);
    IosmuxImgBuf *res = (IosmuxImgBuf *)malloc(sizeof(IosmuxImgBuf));
    if (!res) { free(out.data); return 0; }
    res->w = 0;
    res->h = 0;
    res->data = out.data;
    res->len = out.len;
    return (uint64_t)(uintptr_t)res;

fail:
    deflateEnd(&zs);
    free(out.data);
    return 0;
}

uint64_t iosmux_gzip_decompress(const uint8_t *src, size_t src_len) {
    if (!src || src_len == 0) return 0;
    const size_t MAX_DECOMPRESSED = 32ULL * 1024ULL * 1024ULL;
    z_stream zs;
    memset(&zs, 0, sizeof(zs));
    if (inflateInit2(&zs, 15 + 16) != Z_OK) {
        return 0;
    }

    IosmuxBuf out = {NULL, 0, 0};
    size_t init_cap = src_len * 4;
    if (init_cap < 1024) init_cap = 1024;
    if (init_cap > 4ULL * 1024ULL * 1024ULL) init_cap = 4ULL * 1024ULL * 1024ULL;
    out.data = (uint8_t *)malloc(init_cap);
    if (!out.data) {
        inflateEnd(&zs);
        return 0;
    }
    out.cap = init_cap;

    zs.next_in = (Bytef *)src;
    size_t remaining_in = src_len;
    int done = 0;

    while (!done) {
        if (zs.avail_in == 0 && remaining_in > 0) {
            uInt chunk_in = remaining_in > 0x40000000ULL ? (uInt)0x40000000U : (uInt)remaining_in;
            zs.avail_in = chunk_in;
            remaining_in -= (size_t)chunk_in;
        }
        if (out.len >= MAX_DECOMPRESSED) goto fail;
        if (imgbuf_ensure(&out, 16384) != 0) goto fail;
        zs.next_out = out.data + out.len;
        size_t avail = out.cap - out.len;
        if (avail > MAX_DECOMPRESSED - out.len) avail = MAX_DECOMPRESSED - out.len;
        if (avail > 0x40000000ULL) avail = 0x40000000ULL;
        zs.avail_out = (uInt)avail;
        int rc = inflate(&zs, Z_NO_FLUSH);
        out.len += avail - (size_t)zs.avail_out;
        if (rc == Z_STREAM_END) {
            done = 1;
            break;
        }
        if (rc != Z_OK && rc != Z_BUF_ERROR) goto fail;
        if (rc == Z_BUF_ERROR && zs.avail_in == 0 && remaining_in == 0) goto fail;
    }

    inflateEnd(&zs);
    IosmuxImgBuf *res = (IosmuxImgBuf *)malloc(sizeof(IosmuxImgBuf));
    if (!res) { free(out.data); return 0; }
    res->w = 0;
    res->h = 0;
    res->data = out.data;
    res->len = out.len;
    return (uint64_t)(uintptr_t)res;

fail:
    inflateEnd(&zs);
    free(out.data);
    return 0;
}
