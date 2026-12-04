/*
 * A box's log (ROADMAP M.3).
 *
 * The processes of a box write their output into a pipe, and the box's
 * monitor, on the host, is the one writer of its console.log: no process of
 * the box holds a descriptor of a file of the host's, to write past the cap
 * or to empty the file. The writer stamps each line with the time it began
 * to arrive, RFC 3339 in UTC to the millisecond, as the audit log has its
 * times, and keeps the file under half of the box's cap: past it, the file
 * is copied to console.log.1, in the place of the one before, and emptied
 * where it is, so that every descriptor of console.log, init's among them,
 * stays one of the file the log goes on in. On the disk the two hold the cap
 * at most.
 *
 * logs reads console.log.1 and then console.log, and takes the stamps away
 * unless it is asked for them; with --since it shows the lines from a time
 * on. A line without a stamp, as the whole of a log of 0.11 is, is as old as
 * the line before it.
 */

#include "lightbox.h"

bool parse_log_size(const char *text, uint64_t *bytes) {
    return limit_bytes(text, bytes) && (*bytes == UINT64_MAX || *bytes >= LOG_SIZE_MIN);
}

/* ─── Writing ───────────────────────────────────────────────────────────── */

/* The stamp of now, with the space after it; not NUL-terminated. */
static void stamp_now(const struct log_writer *w, char stamp[LOG_STAMP_LEN + 1]) {
    if (w->stamp) {
        lc_bytes_copy(stamp, w->stamp, UTC_TEXT_LEN);
    } else {
        lc_timespec now = { 0, 0 };
        (void)lc_kernel_get_clock(LC_CLOCK_REALTIME, &now);
        format_utc(stamp, now.seconds, now.nanoseconds);
    }
    stamp[UTC_TEXT_LEN] = ' ';
}

/* A line of lightbox's own, written as it is, past the cap: what the
 * rotation says of itself, which cannot rotate again. */
static void put_note(struct log_writer *w, const char *text) {
    char line[LOG_STAMP_LEN + 256];
    size_t n = 0, len = lc_string_length(text);
    if (len > 200)
        len = 200;
    if (!w->at_line_start)
        line[n++] = '\n';
    stamp_now(w, line + n);
    n += LOG_STAMP_LEN;
    lc_bytes_copy(line + n, "lightbox: ", 10);
    n += 10;
    lc_bytes_copy(line + n, text, len);
    n += len;
    line[n++] = '\n';
    if (lc_kernel_write_all(w->fd, line, n) >= 0)
        w->size += n;
    w->at_line_start = true;
}

/* console.log copied to console.log.1, in the place of the one before, and
 * emptied where it is. The older lines go if they cannot be kept: the cap is
 * held all the same. Where the file cannot be emptied, there is no cap from
 * then on, and the log says so. */
static void log_rotate(struct log_writer *w) {
    char older[MAX_PATH], fresh[MAX_PATH];
    bool kept = false;
    if (w->path && !LC_FORMAT(older, sizeof(older), w->path, ".1").error &&
        !LC_FORMAT(fresh, sizeof(fresh), w->path, ".1.new").error) {
        (void)lc_kernel_unlinkat(AT_FDCWD, older, 0);
        lc_sysret out = lc_kernel_open_file(fresh, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC,
                                            MODE_PRIVATE_FILE);
        if (out >= 0) {
            static char buf[65536];
            uint64_t left = w->size;
            bool copied = lc_kernel_seek_position(w->fd, 0, SEEK_SET) >= 0;
            while (copied && left > 0) {
                lc_sysret n = lc_kernel_read_retry(w->fd, buf, left < sizeof(buf) ? (size_t)left : sizeof(buf));
                if (n <= 0 || lc_kernel_write_all((int32_t)out, buf, (size_t)n) < 0)
                    copied = n == 0;    /* a file shorter than counted is copied whole */
                if (n <= 0)
                    break;
                left -= (uint64_t)n;
            }
            lc_kernel_close_file((int32_t)out);
            kept = copied && lc_kernel_renameat2(AT_FDCWD, fresh, AT_FDCWD, older, 0) >= 0;
            if (!kept)
                (void)lc_kernel_unlinkat(AT_FDCWD, fresh, 0);
        }
    }
    if (lb_sys_ftruncate(w->fd, 0) < 0) {
        w->half = 0;
        put_note(w, "the log cannot be emptied, and grows from here without its cap");
        return;
    }
    w->size = 0;
    if (!kept && w->path && !w->said_rotation_failed) {
        w->said_rotation_failed = true;
        put_note(w, "the log's older lines could not be kept as console.log.1, and are gone");
    }
}

void log_writer_open(struct log_writer *w, int32_t fd, const char *path, uint64_t half) {
    *w = (struct log_writer){ .fd = fd, .half = half, .at_line_start = true, .path = path };
    lc_file_info info;
    if (fd < 0 || lc_file_stat_fd(fd, &info).error)
        return;
    w->size = info.size;
    /* what a start before wrote, cut within a line: this one begins a line of its own */
    char last = '\n';
    if (w->size > 0 && lc_kernel_seek_position(fd, -1, SEEK_END) >= 0 &&
        lc_kernel_read_retry(fd, &last, 1) == 1 && last != '\n' && lc_kernel_write_all(fd, "\n", 1) >= 0)
        w->size++;
    /* a log larger than half of the cap, as one of 0.11 can be, rotates first */
    if (w->half && w->size >= w->half)
        log_rotate(w);
}

/* Bytes into the file, rotating first where they would take it past half of
 * the cap: a buffer of the writer's, at most LOG_BUFFER, goes into one file.
 * The size is the file's own, where it can be read: while a box starts
 * again, the monitor that started it writes what the start says, and the
 * box's new monitor what the box writes. */
static void log_put(struct log_writer *w, const char *data, size_t len) {
    if (len == 0 || w->fd < 0)
        return;
    lc_file_info info;
    if (w->half && !lc_file_stat_fd(w->fd, &info).error)
        w->size = info.size;
    if (w->half && w->size > 0 && w->size + len > w->half)
        log_rotate(w);
    if (lc_kernel_write_all(w->fd, data, len) >= 0)
        w->size += len;
}

void log_write_stamped(struct log_writer *w, const char *data, size_t len) {
    static char out[LOG_BUFFER];
    char stamp[LOG_STAMP_LEN + 1];
    stamp_now(w, stamp);
    size_t o = 0;
    while (len > 0) {
        if (w->at_line_start) {
            if (o + LOG_STAMP_LEN > sizeof(out)) {
                log_put(w, out, o);
                o = 0;
            }
            lc_bytes_copy(out + o, stamp, LOG_STAMP_LEN);
            o += LOG_STAMP_LEN;
            w->at_line_start = false;
        }
        size_t line = 0;
        while (line < len && data[line] != '\n')
            line++;
        bool ends = line < len;
        if (ends)
            line++;                     /* with its newline */
        size_t n = line < sizeof(out) - o ? line : sizeof(out) - o;
        lc_bytes_copy(out + o, data, n);
        o += n;
        data += n;
        len -= n;
        if (ends && n == line)
            w->at_line_start = true;
        if (o == sizeof(out)) {
            log_put(w, out, o);
            o = 0;
        }
    }
    log_put(w, out, o);
}

void log_say(struct log_writer *w, const char *text) {
    char line[320];
    size_t n = 0, len = lc_string_length(text);
    if (len > sizeof(line) - 12)
        len = sizeof(line) - 12;
    if (!w->at_line_start)
        line[n++] = '\n';
    lc_bytes_copy(line + n, "lightbox: ", 10);
    n += 10;
    lc_bytes_copy(line + n, text, len);
    n += len;
    line[n++] = '\n';
    log_write_stamped(w, line, n);
}

enum log_relay_result log_relay(struct log_writer *w, int32_t fd) {
    static char buf[LOG_BUFFER];
    /* a box that writes without end leaves the caller its other work too:
     * 64 reads at a time, a megabyte */
    for (int reads = 0; reads < 64; reads++) {
        lc_sysret n = lc_kernel_read_bytes(fd, buf, sizeof(buf));
        if (n > 0) {
            log_write_stamped(w, buf, (size_t)n);
            continue;
        }
        if (n == -LC_ERR_INTR)
            continue;
        return n == -LC_ERR_AGAIN ? LOG_RELAY_WAIT : LOG_RELAY_END;    /* 0, its end; another error is one too */
    }
    return LOG_RELAY_MORE;
}

bool log_wait_written(const char *path, int64_t ms) {
    lc_sysret fd = lc_kernel_open_file(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC, 0);
    if (fd < 0)
        return true;
    int64_t until = lc_time_monotonic_ms() + ms;
    bool done;
    for (;;) {
        done = lc_kernel_flock((int32_t)fd, LOCK_SH | LOCK_NB) >= 0;
        if (done || lc_time_monotonic_ms() >= until)
            break;
        lc_time_sleep_milliseconds(10);
    }
    lc_kernel_close_file((int32_t)fd);
    return done;
}

/* ─── Reading ───────────────────────────────────────────────────────────── */

static bool digits_at(const char *s, size_t from, size_t count) {
    for (size_t i = from; i < from + count; i++) {
        if (s[i] < '0' || s[i] > '9')
            return false;
    }
    return true;
}

bool log_has_stamp(const char *line, size_t len) {
    /* YYYY-MM-DDTHH:MM:SS.mmmZ and a space */
    return len >= LOG_STAMP_LEN && digits_at(line, 0, 4) && line[4] == '-' && digits_at(line, 5, 2) &&
           line[7] == '-' && digits_at(line, 8, 2) && line[10] == 'T' && digits_at(line, 11, 2) &&
           line[13] == ':' && digits_at(line, 14, 2) && line[16] == ':' && digits_at(line, 17, 2) &&
           line[19] == '.' && digits_at(line, 20, 3) && line[23] == 'Z' && line[24] == ' ';
}

static int number_at(const char *s, size_t from, size_t count) {
    int value = 0;
    for (size_t i = from; i < from + count; i++)
        value = value * 10 + (s[i] - '0');
    return value;
}

bool log_since_parse(const char *text, int64_t now_ms, char since[UTC_TEXT_LEN + 1]) {
    int64_t ms;
    if (parse_duration_ms(text, &ms)) {
        int64_t at = now_ms - ms;
        if (at < 0)
            at = 0;
        format_utc(since, at / 1000, (at % 1000) * 1000000);
        return true;
    }
    /* YYYY-MM-DD, or with THH:MM:SS, a fraction of up to nine digits and Z */
    size_t len = lc_string_length(text);
    if (len < 10 || !digits_at(text, 0, 4) || text[4] != '-' || !digits_at(text, 5, 2) || text[7] != '-' ||
        !digits_at(text, 8, 2))
        return false;
    lc_date_time dt = { .year = number_at(text, 0, 4), .month = number_at(text, 5, 2), .day = number_at(text, 8, 2) };
    int64_t nanoseconds = 0;
    if (len > 10) {
        if (len < 20 || text[10] != 'T' || !digits_at(text, 11, 2) || text[13] != ':' || !digits_at(text, 14, 2) ||
            text[16] != ':' || !digits_at(text, 17, 2))
            return false;
        dt.hour = number_at(text, 11, 2);
        dt.minute = number_at(text, 14, 2);
        dt.second = number_at(text, 17, 2);
        size_t at = 19;
        if (text[at] == '.') {
            size_t first = ++at;
            int64_t scale = 100000000;
            while (at < len && text[at] >= '0' && text[at] <= '9' && at - first < 9) {
                nanoseconds += (text[at] - '0') * scale;
                scale /= 10;
                at++;
            }
            if (at == first)
                return false;
        }
        if (at + 1 != len || text[at] != 'Z')
            return false;
    }
    if (dt.year < 1970 || dt.month < 1 || dt.month > 12 || dt.day < 1 || dt.day > 31 || dt.hour > 23 ||
        dt.minute > 59 || dt.second > 59)
        return false;
    int64_t seconds = lc_time_to_unix(&dt);
    format_utc(since, seconds, nanoseconds);
    /* a day the month does not have comes back as another */
    return number_at(since, 0, 4) == dt.year && number_at(since, 5, 2) == dt.month &&
           number_at(since, 8, 2) == dt.day;
}

void log_filter_start(struct log_filter *f, const char *since, bool timestamps) {
    *f = (struct log_filter){ .since = since && since[0] ? since : NULL, .timestamps = timestamps,
                              .at_line_start = true };
}

static int compare_stamps(const char *a, const char *b) {
    for (size_t i = 0; i < UTC_TEXT_LEN; i++) {
        if (a[i] != b[i])
            return (unsigned char)a[i] < (unsigned char)b[i] ? -1 : 1;
    }
    return 0;
}

/* The head of a line is all there, or the line ended before it: whether the
 * line is shown, and what of its head. */
static size_t filter_head(struct log_filter *f, char *out) {
    bool stamped = log_has_stamp(f->head, f->head_len);
    if (stamped) {
        lc_bytes_copy(f->last, f->head, UTC_TEXT_LEN);
        f->last[UTC_TEXT_LEN] = '\0';
    }
    f->show = !f->since || (f->last[0] && compare_stamps(f->last, f->since) >= 0);
    size_t skip = stamped && !f->timestamps ? LOG_STAMP_LEN : 0, n = 0;
    if (f->show) {
        n = f->head_len - skip;
        lc_bytes_copy(out, f->head + skip, n);
    }
    f->at_line_start = f->head[f->head_len - 1] == '\n';
    f->head_len = 0;
    return n;
}

size_t log_filter_feed(struct log_filter *f, const char *in, size_t len, char *out) {
    size_t o = 0, i = 0;
    while (i < len) {
        if (f->at_line_start) {
            while (i < len && f->head_len < LOG_STAMP_LEN && (f->head_len == 0 || f->head[f->head_len - 1] != '\n'))
                f->head[f->head_len++] = in[i++];
            if (f->head_len < LOG_STAMP_LEN && f->head[f->head_len - 1] != '\n')
                break;                  /* the rest of the head comes with the next piece */
            o += filter_head(f, out + o);
            continue;
        }
        size_t j = i;
        while (j < len && in[j] != '\n')
            j++;
        size_t n = j < len ? j - i + 1 : j - i;
        if (f->show) {
            lc_bytes_copy(out + o, in + i, n);
            o += n;
        }
        if (j < len)
            f->at_line_start = true;
        i += n;
    }
    return o;
}

size_t log_filter_end(struct log_filter *f, char *out) {
    if (!f->at_line_start || f->head_len == 0)
        return 0;
    return filter_head(f, out);
}
