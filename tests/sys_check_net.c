/*
 * The part of the check of lightbox_seccomp.h that needs the C library's
 * headers: the families and types of sockets, which the kernel's headers for
 * programs leave to sys/socket.h. tests/sys_check.c takes the kernel's own
 * definitions of things the C library also defines, so the two cannot share
 * a file.
 *
 *   make check-sys
 *
 * compiles both. Nothing is linked or run.
 */

#define LIGHTBOX_SYS_CHECK 1

#include <stdint.h>

#include <sys/socket.h>

#include "../lightbox_seccomp.h"

#define SAME_VALUE(ours, theirs) \
    _Static_assert((ours) == (theirs), #ours " differs from " #theirs)

/* the socket a published port's relay opens to the box (ROADMAP N.1), which
 * its filter allows alone */
SAME_VALUE(LB_SECCOMP_RELAY_SOCKET_TYPE, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC);

/* the families the allow-list's socket and socketpair take */
SAME_VALUE(LB_SECCOMP_AF_UNIX, AF_UNIX);
SAME_VALUE(LB_SECCOMP_AF_INET, AF_INET);
SAME_VALUE(LB_SECCOMP_AF_INET6, AF_INET6);
SAME_VALUE(LB_SECCOMP_AF_NETLINK, AF_NETLINK);
