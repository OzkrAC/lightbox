#ifndef LIGHTBOX_SYS_H
#define LIGHTBOX_SYS_H

/*
 * lightbox's system layer: the headers of lightc's that name what lightbox
 * asks of the kernel, and the little that lightc does not have.
 *
 * lightc wraps every system call lightbox makes but three, and names every
 * constant and structure of the kernel's that it uses (ROADMAP L.1): by the
 * kernel's own name where the kernel's headers for programs have one, such
 * as O_PATH, MOUNT_ATTR_IDMAP, NLMSG_ERROR or SIOCGIFFLAGS; an errno as
 * LC_ERR_ and its name without the E, such as LC_ERR_NOENT; and by a name of
 * lightc's own where the kernel has none or lightc took its own, such as
 * LC_SIGPIPE, LC_AF_INET, lc_file_info or lc_queued_signal. lightc holds
 * those to the kernel's headers itself, on both of its arches.
 *
 * This is the only place in lightbox that may hold a raw syscall number.
 * tests/sys_check.c compares each with the kernel's headers for x86_64 and
 * aarch64 (make check-sys), so that a wrong one fails the build instead of
 * calling a different syscall. tests/sys_lightc.sh, which make check-sys
 * runs too, fails where lightc comes to have what this file still holds: a
 * function of its kernel layer for a call wrapped here, in lightc's index of
 * its API, a syscall number, or a constant or a structure of the same name.
 * Delete an entry then, and take lightc's.
 */

#ifdef LIGHTBOX_SYS_CHECK
/* tests/sys_check.c: numbers only, compiled without lightc. */
#include <stdint.h>
#else
#include <lightc/syscall.h>
#include <lightc/types.h>
#include <lightc/result.h>
#include <lightc/signal.h>
#include <lightc/io.h>
#include <lightc/socket.h>
#include <lightc/netlink.h>
#endif

/* ─── Syscall numbers ───────────────────────────────────────────────────── */

/* faccessat(2), which lightc does not wrap: it wraps faccessat2 alone;
 * ftruncate(2), which it neither wraps nor makes */
#if defined(__x86_64__)
#define LB_SYS_faccessat  269
#define LB_SYS_ftruncate  77
#elif defined(__aarch64__)
#define LB_SYS_faccessat  48
#define LB_SYS_ftruncate  46
#else
#error "lightbox supports x86_64 and aarch64 only"
#endif

/* ─── Wrappers ──────────────────────────────────────────────────────────── */

#ifndef LIGHTBOX_SYS_CHECK

/* faccessat without flags: what kernels before 5.8, which have no
 * faccessat2, answer with. 0, or a negative errno, as lightc's own
 * wrappers return. */
static inline lc_sysret lb_sys_faccessat(int32_t dirfd, const char *path, int32_t mode) {
    return lc_syscall3(LB_SYS_faccessat, dirfd, (int64_t)path, mode);
}

/* exit(2), by lightc's number: it ends the calling thread, and with it a
 * process of one thread, as a child of fork is. Seccomp's strict mode allows
 * it, and not the exit_group that lc_kernel_exit makes (ROADMAP L.3); lightc
 * makes it only in its threads' own ends and in lc_exit, which runs the
 * process's handlers first. */
static inline _Noreturn void lb_sys_exit_thread(int32_t code) {
    for (;;)
        (void)lc_syscall1(SYS_exit, code);
}

/* ftruncate(2): a box's
 * monitor empties its console.log in place once it has copied it to
 * console.log.1 (ROADMAP M.3), so that every descriptor of the log, init's
 * among them, stays one of the file the log goes on in. 0, or a negative
 * errno, as lightc's own wrappers return. */
static inline lc_sysret lb_sys_ftruncate(int32_t fd, int64_t length) {
    return lc_syscall2(LB_SYS_ftruncate, fd, length);
}

#endif /* LIGHTBOX_SYS_CHECK */

#endif
