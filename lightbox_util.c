#include "lightbox.h"
#include "lightbox_devices.h"

void print_str(int32_t fd, const char *s) {
    lc_print_string(fd, s, lc_string_length(s));
}

int failure_status = 1;

/* What a failure does before it ends the process, in the process that asked
 * for it only, as a child it forks has not asked: exec's end in the audit
 * log. Done once. */
static void (*before_failing)(void);
static int32_t before_failing_pid;

void on_failure(void (*fn)(void)) {
    before_failing = fn;
    before_failing_pid = fn ? lc_kernel_get_process_id() : 0;
}

void fail_now(void) {
    void (*fn)(void) = before_failing;
    before_failing = NULL;
    if (fn && before_failing_pid == lc_kernel_get_process_id())
        fn();
    lc_kernel_exit(failure_status);
}

void die(const char *msg) {
    print_str(STDERR, msg);
    lc_print_char(STDERR, '\n');
    fail_now();
}

void die2(const char *prefix, const char *detail) {
    print_str(STDERR, prefix);
    print_str(STDERR, detail);
    lc_print_char(STDERR, '\n');
    fail_now();
}

bool streq(const char *a, const char *b) {
    size_t la = lc_string_length(a);
    size_t lb = lc_string_length(b);
    if (la != lb) return false;
    return lc_string_equal(a, la, b, lb);
}

/*
 * Text that has to arrive whole. None of these cut: a source that does not
 * fit is not copied in part, and the caller is told.
 */

/* dst is src, or an empty string and false when src does not fit */
bool str_copy(char *dst, const char *src, size_t max) {
    size_t len = lc_string_length(src);
    if (len >= max) {
        if (max > 0) dst[0] = '\0';
        return false;
    }
    lc_bytes_copy(dst, src, len);
    dst[len] = '\0';
    return true;
}

/* src after the pos characters dst holds: the new length. When it does not
 * fit nothing is appended and *overflow is set, and stays set, so a text can
 * be put together from many pieces and asked once whether it is whole. */
size_t str_append(char *dst, size_t pos, const char *src, size_t max, bool *overflow) {
    size_t len = lc_string_length(src);
    if (pos >= max || len >= max - pos) {
        *overflow = true;
        if (pos < max) dst[pos] = '\0';
        return pos;
    }
    lc_bytes_copy(dst + pos, src, len);
    dst[pos + len] = '\0';
    return pos + len;
}

void str_copy_or_die(char *dst, const char *src, size_t max, const char *what) {
    if (str_copy(dst, src, max))
        return;
    print_str(STDERR, "Error: ");
    print_str(STDERR, what);
    print_str(STDERR, " is too long: ");
    print_str(STDERR, src);
    print_str(STDERR, "\n");
    lc_kernel_exit(failure_status);
}

/* a, a slash and b, by lightc's join: it refuses an empty part, and a ".."
 * in b, which could lead out of a, as it refuses a path that does not fit */
void path_join_or_die(char *buf, size_t bufsz, const char *a, const char *b) {
    lc_result joined = lc_path_join(buf, bufsz, a, b);
    if (!joined.error)
        return;
    (void)LC_PRINT_LINE(STDERR, "Error: ", joined.error == LC_ERR_NAMETOOLONG ? "path is too long: " : "not a path: ",
                        a, " and ", b);
    lc_kernel_exit(failure_status);
}

/* "/proc/<pid><suffix>", by lightc's: for a pid above 0 only, as lightc
 * reads 0 as the caller, /proc/self, and a pid that is not one must name
 * no process, lightbox's least of all */
bool proc_pid_path(char *buf, size_t bufsz, int pid, const char *suffix) {
    if (pid <= 0) {
        if (bufsz > 0)
            buf[0] = '\0';
        return false;
    }
    return !lc_proc_path(buf, bufsz, pid, suffix).error;
}

/* An int from min to max, by lightc's reading of a whole number: digits,
 * a minus sign before them for one below 0, no zero in front, and nothing
 * else. */
bool parse_int_in(const char *s, int min, int max, int *out) {
    lc_result number = lc_parse_int64(s, s ? lc_string_length(s) : 0, min, max);
    if (number.error)
        return false;
    *out = (int)number.value;
    return true;
}

bool parse_seconds(const char *s, int *out) {
    return parse_int_in(s, 0, SECONDS_MAX, out);
}

bool parse_duration_ms(const char *text, int64_t *ms) {
    lc_result duration = lc_parse_duration_ms(text, text ? lc_string_length(text) : 0, 1, DURATION_MAX_MS);
    if (duration.error)
        return false;
    *ms = duration.value;
    return true;
}

int fmt_int(char *buf, int val) {
    if (val == 0) { buf[0] = '0'; buf[1] = '\0'; return 1; }
    int neg = val < 0, len = 0;
    char tmp[16];
    unsigned int rest = neg ? 0u - (unsigned int)val : (unsigned int)val;
    while (rest > 0) { tmp[len++] = (char)('0' + rest % 10); rest /= 10; }
    int pos = 0;
    if (neg) buf[pos++] = '-';
    for (int i = len - 1; i >= 0; i--) buf[pos++] = tmp[i];
    buf[pos] = '\0';
    return pos;
}

lc_result write_text(const char *path, const char *text, int32_t mode, int32_t flags) {
    return lc_file_write_all_flags(path, text, lc_string_length(text), mode, flags);
}

static const char *pick_tool_path(const char *const *candidates, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (lc_file_exists(candidates[i]).value)
            return candidates[i];
    }
    return candidates[0];
}

const char *tool_path_iptables_restore(void) {
    static const char *const candidates[] = {
        "/usr/sbin/iptables-restore",
        "/sbin/iptables-restore",
        "/usr/bin/iptables-restore",
        "/bin/iptables-restore",
        "/usr/sbin/iptables-nft-restore",
        "/sbin/iptables-nft-restore",
        "/usr/bin/iptables-nft-restore",
        "/bin/iptables-nft-restore",
    };
    return pick_tool_path(candidates, sizeof(candidates) / sizeof(candidates[0]));
}

const char *tool_path_iptables(void) {
    static const char *const candidates[] = {
        "/usr/sbin/iptables",
        "/sbin/iptables",
        "/usr/bin/iptables",
        "/bin/iptables",
        "/usr/sbin/iptables-nft",
        "/sbin/iptables-nft",
        "/usr/bin/iptables-nft",
        "/bin/iptables-nft",
    };
    return pick_tool_path(candidates, sizeof(candidates) / sizeof(candidates[0]));
}

/* ip6tables, for the rules of IPv6 under firewall_backend = iptables
 * (ROADMAP N.3): from the same package as iptables, in the same places */
const char *tool_path_ip6tables_restore(void) {
    static const char *const candidates[] = {
        "/usr/sbin/ip6tables-restore",
        "/sbin/ip6tables-restore",
        "/usr/bin/ip6tables-restore",
        "/bin/ip6tables-restore",
        "/usr/sbin/ip6tables-nft-restore",
        "/sbin/ip6tables-nft-restore",
        "/usr/bin/ip6tables-nft-restore",
        "/bin/ip6tables-nft-restore",
    };
    return pick_tool_path(candidates, sizeof(candidates) / sizeof(candidates[0]));
}

const char *tool_path_ip6tables(void) {
    static const char *const candidates[] = {
        "/usr/sbin/ip6tables",
        "/sbin/ip6tables",
        "/usr/bin/ip6tables",
        "/bin/ip6tables",
        "/usr/sbin/ip6tables-nft",
        "/sbin/ip6tables-nft",
        "/usr/bin/ip6tables-nft",
        "/bin/ip6tables-nft",
    };
    return pick_tool_path(candidates, sizeof(candidates) / sizeof(candidates[0]));
}

const char *tool_path_nft(void) {
    static const char *const candidates[] = {
        "/usr/sbin/nft",
        "/sbin/nft",
        "/usr/bin/nft",
        "/bin/nft",
    };
    return pick_tool_path(candidates, sizeof(candidates) / sizeof(candidates[0]));
}

const char *tool_path_cp(void) {
    static const char *const candidates[] = {
        "/bin/cp",
        "/usr/bin/cp",
    };
    return pick_tool_path(candidates, sizeof(candidates) / sizeof(candidates[0]));
}

const char *tool_path_rm(void) {
    static const char *const candidates[] = {
        "/bin/rm",
        "/usr/bin/rm",
    };
    return pick_tool_path(candidates, sizeof(candidates) / sizeof(candidates[0]));
}


bool tool_available(const char *path) {
    return path && path[0] && lc_file_exists(path).value;
}

void require_tool(const char *label, const char *path) {
    if (tool_available(path))
        return;
    print_str(STDERR, "Error: required host tool is missing: ");
    print_str(STDERR, label);
    print_str(STDERR, " (expected at ");
    print_str(STDERR, path ? path : "-");
    print_str(STDERR, ")\n");
    lc_kernel_exit(failure_status);
}


/* <root>/<dir>, opened as a process whose root is <root> would find it. */
static lc_sysret open_dir_in_root(const char *root, const char *dir, bool make) {
    lc_sysret rootfd = lc_kernel_open_file(root, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (rootfd < 0)
        return rootfd;
    if (make)
        lc_kernel_mkdirat((int32_t)rootfd, dir, 0755);      /* a link of that name stays what it is */

    lc_open_how how = {
        .flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC,
        .mode = 0,
        .resolve = RESOLVE_IN_ROOT,
    };
    lc_sysret dirfd = lc_kernel_openat2((int32_t)rootfd, dir, &how, sizeof(how));
    lc_kernel_close_file((int32_t)rootfd);
    return dirfd;
}

int write_file_in_root(const char *root, const char *dir, const char *name,
                       const char *data, int32_t mode) {
    lc_sysret dirfd = open_dir_in_root(root, dir, true);
    if (dirfd < 0)
        return -1;

    /* lightc's atomic write, with name looked up in that directory as in a
     * root: a new file under another name, written, synced and renamed over
     * whatever had the name, a link too, never through it, and the
     * directory synced. */
    lc_result written = lc_file_write_all_at((int32_t)dirfd, name, data, lc_string_length(data), mode,
                                             LC_FILE_WRITE_ATOMIC | LC_FILE_WRITE_IN_ROOT);
    lc_kernel_close_file((int32_t)dirfd);
    return written.error ? -1 : 0;
}

int read_file_in_root(const char *root, const char *dir, const char *name, char *buf, size_t bufsz) {
    buf[0] = '\0';
    lc_sysret dirfd = open_dir_in_root(root, dir, false);
    if (dirfd == -LC_ERR_NOENT)
        return 0;
    if (dirfd < 0)
        return -1;

    lc_sysret fd = lc_kernel_open_file_at((int32_t)dirfd, name,
                                          O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0);
    lc_kernel_close_file((int32_t)dirfd);
    if (fd == -LC_ERR_NOENT)
        return 0;
    if (fd < 0)
        return -1;

    lc_file_info stx;
    lc_sysret n = -1;
    if (!lc_file_stat_fd((int32_t)fd, &stx).error &&
        stx.type == LC_DT_REG)
        n = lc_kernel_read_all((int32_t)fd, buf, bufsz);
    lc_kernel_close_file((int32_t)fd);
    if (n < 0 || (size_t)n >= bufsz) {
        buf[0] = '\0';
        return -1;              /* not a file to read, or more than fits */
    }
    buf[n] = '\0';
    return (int)n;
}


int read_file(const char *path, char *buf, size_t bufsz) {
    lc_sysret fd = lc_kernel_open_file(path, O_RDONLY, 0);
    if (fd < 0) return -1;
    lc_sysret n = lc_kernel_read_bytes((int32_t)fd, buf, bufsz - 1);
    lc_kernel_close_file((int32_t)fd);
    if (n < 0) return -1;
    buf[n] = '\0';
    return (int)n;
}

/* access(2) as faccessat2 has it, and as faccessat on a kernel before 5.8,
 * where faccessat2 is not, so that doctor can say which kernel it is on. */
static lc_sysret access_path(const char *path, int32_t mode) {
    lc_sysret rc = lc_kernel_faccessat2(AT_FDCWD, path, mode, 0);
    if (rc == -LC_ERR_NOSYS)
        rc = lb_sys_faccessat(AT_FDCWD, path, mode);
    return rc;
}

bool path_executable(const char *path) {
    return access_path(path, X_OK) == 0;
}

bool kernel_release_at_least(const char *release, int want_major, int want_minor, int *major, int *minor) {
    *major = *minor = -1;
    int parts[2] = { 0, 0 };
    const char *p = release;
    for (int i = 0; i < 2; i++) {
        if (*p < '0' || *p > '9')
            return false;
        int n = 0;
        while (*p >= '0' && *p <= '9' && n < 100000)
            n = n * 10 + (*p++ - '0');
        parts[i] = n;
        if (i == 0) {
            if (*p != '.')
                return false;
            p++;
        }
    }
    *major = parts[0];
    *minor = parts[1];
    return parts[0] > want_major || (parts[0] == want_major && parts[1] >= want_minor);
}

/* ─── Running programs ──────────────────────────────────────────────────── */

/* The environment of every tool lightbox runs: a fixed PATH and nothing of
 * the caller's. */
const char *const TOOL_ENV[] = { "PATH=/usr/bin:/bin:/usr/sbin:/sbin", NULL };

/* execve takes char *const[] for historical reasons and never writes to the
 * strings. This is the one place that drops the const lightbox keeps on them;
 * going through an integer says so to the compiler. */
lc_sysret exec_program(const char *prog, const char *const argv[], const char *const envp[]) {
    return lc_kernel_execute(prog, (char *const *)(uintptr_t)argv, (char *const *)(uintptr_t)envp);
}

/* Wait for one child, however often a signal interrupts the wait, as
 * lightc's wait leaves to its caller. 0 with *status filled in, or -1 when
 * the child cannot be waited for. */
int wait_child(int32_t pid, lc_wait_status *status) {
    for (;;) {
        lc_result got = lc_process_wait_pid(pid, 0, status);
        if (!got.error)
            return got.value == pid ? 0 : -1;
        if (got.error != LC_ERR_INTR)
            return -1;
    }
}

bool child_ended(int32_t pid, lc_wait_status *status) {
    lc_result got = lc_process_wait_pid(pid, LC_WAIT_NOHANG, status);
    return !got.error && got.value == pid;
}

/* close_range alone, as lc_close_all_except would not: where close_range is
 * refused, lightc's goes on through /proc/self/fd or up to RLIMIT_NOFILE,
 * which an fd above that limit would outlast. A child that is to read
 * someone else's bytes fails closed instead. */
int close_all_fds_but(int32_t a, int32_t b, int32_t c) {
    int32_t keep[3] = { a, b, c };
    for (int i = 0; i < 3; i++)
        for (int j = i + 1; j < 3; j++)
            if (keep[j] < keep[i]) {
                int32_t t = keep[i];
                keep[i] = keep[j];
                keep[j] = t;
            }
    if (keep[0] < 0 || keep[0] == keep[1] || keep[1] == keep[2])
        return -1;
    uint32_t from = 0;
    for (int i = 0; i < 3; i++) {
        if ((uint32_t)keep[i] > from && lc_kernel_close_range(from, (uint32_t)keep[i] - 1, 0) < 0)
            return -1;
        from = (uint32_t)keep[i] + 1;
    }
    return lc_kernel_close_range(from, ~0U, 0) < 0 ? -1 : 0;
}

static lc_sysret read_retry(int32_t fd, void *buf, size_t len) {
    for (;;) {
        lc_sysret n = lc_kernel_read_bytes(fd, buf, len);
        if (n != -LC_ERR_INTR)
            return n;
    }
}

/* "Error: <before><what><after><number>)" or, with after == NULL,
 * "Error: <before><what>". */
static void report_failure(const char *before, const char *prog, const char *after, int number) {
    print_str(STDERR, "Error: ");
    print_str(STDERR, before);
    print_str(STDERR, prog);
    if (after) {
        char digits[16];
        fmt_int(digits, number);
        print_str(STDERR, after);
        print_str(STDERR, digits);
        print_str(STDERR, ")");
    }
    lc_print_char(STDERR, '\n');
}

struct run_opts {
    const char *const *envp;    /* NULL: TOOL_ENV */
    bool   quiet;               /* the program's stdout and stderr go to /dev/null */
    char  *capture;             /* when set, its stdout is collected here as a string */
    size_t capture_size;
    bool   capture_stderr;      /* and its stderr with it */
    const char *input;          /* when set, its stdin, at most RUN_INPUT_MAX bytes */
};

/*
 * Fork, execute prog and wait for it. The one place lightbox does this.
 *
 * Returns the program's exit status (0 to 255), or one of the RUN_* values of
 * lightbox.h when there is no exit status to return: no child could be made,
 * the program could not be executed, a signal ended it, or it could not be
 * waited for. Those four are reported on stderr here, in quiet mode too,
 * because no caller can tell them from each other otherwise. A non-zero exit
 * status is not reported: the program has said why, and for some callers it
 * is an answer ("no such interface"), not a failure.
 *
 * Whether execve worked is learned through a close-on-exec pipe: a successful
 * execve closes it, a failed one is followed by its errno.
 */
static int run_program(const char *prog, const char *const argv[], const struct run_opts *opts) {
    int32_t exec_pipe[2];
    int32_t out_pipe[2] = { -1, -1 };
    int32_t in_pipe[2] = { -1, -1 };

    /* The input is in its pipe before there is a program to read it: a pipe
     * holds this much, so the write does not wait, and nothing can make it
     * fail half way, as a program that ends before it has read would. */
    if (opts->input) {
        size_t len = lc_string_length(opts->input);
        if (len > RUN_INPUT_MAX) {
            report_failure("the input is too long for ", prog, NULL, 0);
            return RUN_FORK_FAILED;
        }
        lc_sysret made = lc_kernel_create_pipe(in_pipe, O_CLOEXEC);
        if (made < 0) {
            report_failure("cannot start ", prog, " (no pipe for its input, errno ", (int)-made);
            return RUN_FORK_FAILED;
        }
        lc_sysret wrote = lc_kernel_write_all(in_pipe[1], opts->input, len);
        lc_kernel_close_file(in_pipe[1]);
        if (wrote < 0 || (size_t)wrote != len) {
            lc_kernel_close_file(in_pipe[0]);
            report_failure("the input did not go into the pipe of ", prog, NULL, 0);
            return RUN_FORK_FAILED;
        }
    }

    lc_sysret rc = lc_kernel_create_pipe(exec_pipe, O_CLOEXEC);
    if (rc >= 0 && opts->capture) {
        rc = lc_kernel_create_pipe(out_pipe, O_CLOEXEC);
        if (rc < 0) {
            lc_kernel_close_file(exec_pipe[0]);
            lc_kernel_close_file(exec_pipe[1]);
        }
    }
    if (rc < 0) {
        if (in_pipe[0] >= 0)
            lc_kernel_close_file(in_pipe[0]);
        report_failure("cannot start ", prog, " (pipe failed, errno ", (int)-rc);
        return RUN_FORK_FAILED;
    }

    lc_sysret pid = lc_kernel_fork();
    if (pid < 0) {
        if (in_pipe[0] >= 0)
            lc_kernel_close_file(in_pipe[0]);
        lc_kernel_close_file(exec_pipe[0]);
        lc_kernel_close_file(exec_pipe[1]);
        if (opts->capture) {
            lc_kernel_close_file(out_pipe[0]);
            lc_kernel_close_file(out_pipe[1]);
        }
        report_failure("cannot start ", prog, " (fork failed, errno ", (int)-pid);
        return RUN_FORK_FAILED;
    }

    if (pid == 0) {
        /* a tool starts with no signal blocked, whatever the caller blocks */
        uint64_t no_signals = 0;
        lc_kernel_set_signal_mask(LC_SIG_SETMASK, &no_signals, NULL);

        if (opts->quiet) {
            lc_sysret devnull = lc_kernel_open_file("/dev/null", O_WRONLY, 0);
            if (devnull >= 0) {
                lc_kernel_duplicate_fd((int32_t)devnull, STDOUT, 0);
                lc_kernel_duplicate_fd((int32_t)devnull, STDERR, 0);
            }
        }
        if (opts->capture)
            lc_kernel_duplicate_fd(out_pipe[1], STDOUT, 0);
        if (opts->capture && opts->capture_stderr)
            lc_kernel_duplicate_fd(out_pipe[1], STDERR, 0);
        if (in_pipe[0] >= 0)
            lc_kernel_duplicate_fd(in_pipe[0], STDIN, 0);

        lc_sysret failed = exec_program(prog, argv, opts->envp ? opts->envp : TOOL_ENV);
        int32_t exec_errno = (int32_t)-failed;
        lc_kernel_write_bytes(exec_pipe[1], &exec_errno, sizeof(exec_errno));
        lc_kernel_exit(127);
    }

    lc_kernel_close_file(exec_pipe[1]);
    if (in_pipe[0] >= 0)
        lc_kernel_close_file(in_pipe[0]);

    if (opts->capture) {
        lc_kernel_close_file(out_pipe[1]);
        size_t have = 0;
        for (;;) {
            /* keep what fits and read the rest away, so the program is never
             * left blocked on a full pipe */
            char spill[256];
            bool room = have + 1 < opts->capture_size;
            lc_sysret n = room
                ? read_retry(out_pipe[0], opts->capture + have, opts->capture_size - 1 - have)
                : read_retry(out_pipe[0], spill, sizeof(spill));
            if (n <= 0)
                break;
            if (room)
                have += (size_t)n;
        }
        if (opts->capture_size > 0)
            opts->capture[have] = '\0';
        lc_kernel_close_file(out_pipe[0]);
    }

    int32_t exec_errno = 0;
    lc_sysret told = read_retry(exec_pipe[0], &exec_errno, sizeof(exec_errno));
    lc_kernel_close_file(exec_pipe[0]);

    lc_wait_status status;
    if (wait_child((int32_t)pid, &status) < 0) {
        report_failure("lost track of ", prog, NULL, 0);
        return RUN_WAIT_FAILED;
    }
    if (told == (lc_sysret)sizeof(exec_errno)) {
        report_failure("cannot execute ", prog, " (errno ", exec_errno);
        return RUN_EXEC_FAILED;
    }
    if (status.state != LC_CHILD_EXITED) {
        report_failure("", prog, " was killed (signal ", status.signal);
        return RUN_SIGNALED;
    }
    return status.code;
}

int run_cmd(const char *prog, const char *const argv[]) {
    return run_program(prog, argv, &(struct run_opts){ 0 });
}

int run_cmd_quiet(const char *prog, const char *const argv[]) {
    return run_program(prog, argv, &(struct run_opts){ .quiet = true });
}

int run_cmd_env(const char *prog, const char *const argv[], const char *const envp[]) {
    return run_program(prog, argv, &(struct run_opts){ .envp = envp });
}

int run_cmd_capture(const char *prog, const char *const argv[], char *out, size_t outsz) {
    return run_program(prog, argv, &(struct run_opts){ .capture = out, .capture_size = outsz });
}

int run_cmd_capture_quiet(const char *prog, const char *const argv[], char *out, size_t outsz) {
    return run_program(prog, argv, &(struct run_opts){ .capture = out, .capture_size = outsz, .quiet = true });
}

int run_cmd_input(const char *prog, const char *const argv[], const char *input, bool quiet) {
    return run_program(prog, argv, &(struct run_opts){ .input = input, .quiet = quiet });
}

int run_cmd_input_capture(const char *prog, const char *const argv[], const char *input, char *out, size_t outsz) {
    return run_program(prog, argv, &(struct run_opts){ .input = input, .capture = out, .capture_size = outsz,
                                                       .capture_stderr = true });
}

void require_rm_rf(const char *path) {
    const char *argv[] = { "rm", "-rf", path, NULL };
    if (run_cmd(tool_path_rm(), argv) != 0)
        die2("Error: rm -rf failed: ", path);
}

/* ─── Directories and the loopback interface ────────────────────────────── */

/*
 * What "mkdir -p" does, by lightc's lc_directory_create_all: make the
 * directory and every missing one above it, with mode 0755 before the umask.
 * 0, or -1 once the path and the errno have been reported. Something that is
 * in the way of a directory is an error: "not a directory" for the path
 * itself, and ENOTDIR for a file above it, which lightc does not tell apart.
 */
int make_dirs(const char *path) {
    lc_result made = lc_directory_create_all(path, 0755);
    if (made.error == LC_ERR_NOTDIR && lc_file_exists(path).value)
        report_failure("not a directory: ", path, NULL, 0);
    else if (made.error)
        report_failure("cannot make directory: ", path, " (errno ", (int)made.error);
    return made.error ? -1 : 0;
}

/*
 * What "ip link set lo up" does: read the loopback interface's flags, add
 * "up", write them back. Any socket carries the two requests. 0, or -1 once
 * the failing step and its errno have been reported.
 */
int loopback_up(void) {
    lc_result made = lc_socket_open(LC_AF_INET, LC_SOCK_DGRAM, 0);
    if (made.error) {
        report_failure("cannot bring up ", "lo", ": no socket (errno ", made.error);
        return -1;
    }
    int32_t fd = (int32_t)made.value;

    lc_ifreq ifr = { .name = "lo" };
    lc_sysret rc = lc_kernel_device_control(fd, SIOCGIFFLAGS, &ifr);
    if (rc >= 0) {
        ifr.flags |= IFF_UP;
        rc = lc_kernel_device_control(fd, SIOCSIFFLAGS, &ifr);
    }
    lc_kernel_close_file(fd);

    if (rc < 0) {
        report_failure("cannot bring up ", "lo", " (errno ", (int)-rc);
        return -1;
    }
    return 0;
}

/* ─── Mounting ──────────────────────────────────────────────────────────── */

/* What a mount carries that a change of its flags would drop unless the call
 * names it again. In f_flags of statfs these have the bits mount(2) takes. */
#define MOUNT_KEPT_FLAGS (ST_RDONLY | ST_NOSUID | ST_NODEV | ST_NOEXEC)

/*
 * mount(2), checked: 0, or -1 once the target and the errno have been
 * reported.
 *
 * The arguments reach the kernel as they are, with one addition. Changing the
 * flags of a mount (MS_REMOUNT | MS_BIND) replaces all of them, so a call
 * that asks for nosuid would quietly take nodev away. Here such a call keeps
 * read-only, nosuid, nodev and noexec from what the mount has now: it can add
 * restrictions and never removes one. mount(8), which lightbox ran for every
 * mount until 0.2, behaved the same way. It keeps how the mount keeps access
 * times too, unless the call says: in a user namespace, a mount that came
 * with the copy of the host's may not have that changed.
 */
int do_mount(const char *source, const char *target,
             const char *fstype, uint64_t flags, const char *data) {
    lc_sysret rc = 0;

    if ((flags & MS_REMOUNT) && (flags & MS_BIND)) {
        lc_statfs now;
        rc = lc_kernel_statfs(target, &now);
        if (rc >= 0)
            flags |= (uint64_t)now.flags & MOUNT_KEPT_FLAGS;
        if (rc >= 0 && !(flags & (MS_NOATIME | MS_RELATIME | MS_STRICTATIME))) {
            uint64_t f = (uint64_t)now.flags;
            flags |= (f & ST_NOATIME) ? MS_NOATIME : (f & ST_RELATIME) ? MS_RELATIME : MS_STRICTATIME;
            flags |= (f & ST_NODIRATIME) ? MS_NODIRATIME : 0;
        }
    }
    if (rc >= 0)
        rc = lc_kernel_mount(source, target, fstype, flags, data);
    if (rc < 0) {
        report_failure("mount failed: ", target, " (errno ", (int)-rc);
        return -1;
    }
    return 0;
}

void require_mount(const char *source, const char *target,
                   const char *fstype, uint64_t flags, const char *data) {
    if (do_mount(source, target, fstype, flags, data) != 0)
        lc_kernel_exit(failure_status);      /* do_mount has said what failed */
}

/* ─── The device program ────────────────────────────────────────────────── */

bool bpf_call_missing(void) {
    /* given no program, refused whoever asks; ENOSYS where there is no call */
    return lc_kernel_bpf(LB_BPF_PROG_LOAD, NULL, 0) == -LC_ERR_NOSYS;
}

lc_sysret device_program_load(const struct lb_dev_row *extra, size_t nextra, char *log, uint32_t log_size) {
    static struct lb_ebpf_insn prog[LB_DEV_PROG_MAX];
    if (log && log_size)
        log[0] = '\0';
    size_t len = lb_devices_build_with(prog, extra, nextra);
    if (len == 0 || len != LB_DEV_PROG_LEN_FOR(nextra))
        return -LC_ERR_INVAL;
    /* It calls no helper of the kernel's, which is all a license decides. */
    lc_bpf_prog_load load = {
        .program_type = LB_BPF_PROG_TYPE_CGROUP_DEVICE,
        .instruction_count = (uint32_t)len,
        .instructions = (const lc_bpf_insn *)(const void *)prog,
        .license = "",
        .name = "lightbox_dev",
    };
    lc_sysret fd = lc_kernel_bpf(LB_BPF_PROG_LOAD, &load, sizeof(load));
    if (fd < 0 && fd != -LC_ERR_PERM && log && log_size > 1) {
        load.log_level = 1;
        load.log_size = log_size;
        load.log_buffer = log;
        lc_sysret again = lc_kernel_bpf(LB_BPF_PROG_LOAD, &load, sizeof(load));
        if (again >= 0)
            lc_kernel_close_file((int32_t)again);
        log[log_size - 1] = '\0';
    }
    return fd;
}
