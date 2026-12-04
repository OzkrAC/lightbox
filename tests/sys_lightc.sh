#!/bin/sh
# Fail where lightc has what lightbox_sys.h still holds of its own (ROADMAP
# L.1), as that file's rule asks:
#
#   - a system call one of its wrappers makes, which a function of lightc's
#     kernel layer makes too, by lightc's index of its API (api/index.md);
#   - a syscall number LB_SYS_<name>, where lightc defines SYS_<name>;
#   - a constant LB_<name>, where lightc defines <name> or LC_<name>, or
#     LC_ERR_<name> without its E for an errno;
#   - a structure struct lb_<name>, where lightc lays out lc_<name>
#     (api/layout-x86_64.txt).
#
# A name lightc gives another spelling, as it gives faccessat2 and not
# faccessat, is not found: the check is of what lightc's files say, and
# reading lightc's index when a release of it is taken stays the rest.
#
#   sh tests/sys_lightc.sh lightbox_sys.h lightc
#
# make check-sys runs it. It reads files only: it compiles and runs nothing.

set -u

sys=${1:?usage: sys_lightc.sh lightbox_sys.h lightc-tree}
lightc=${2:?usage: sys_lightc.sh lightbox_sys.h lightc-tree}
index=$lightc/api/index.md
layout=$lightc/api/layout-x86_64.txt
headers=$lightc/include/lightc

for f in "$sys" "$index" "$layout" "$headers/syscall.h"; do
    [ -r "$f" ] || { echo "sys_lightc: cannot read $f" >&2; exit 2; }
done

# What lightc's kernel layer makes: one line per function, its name and the
# calls of its Syscalls column, the second column from the end of its row.
kernel_calls=$(awk 'index($0, "| `") == 1 {
        n = split($0, f, / \| /)
        if (f[n - 2] != "kernel") next
        name = f[1]; gsub(/^\| `|`$/, "", name)
        calls = f[n - 1]; sub(/,.*/, "", calls)
        print name, calls
    }' "$index")
rows=$(printf '%s\n' "$kernel_calls" | grep -c .)
if [ "$rows" -lt 50 ]; then
    echo "sys_lightc: $index has $rows rows of the kernel layer; has its format changed?" >&2
    exit 2
fi

# Every name lightc's headers define: a macro, or a constant of an enum.
lightc_names=$(cat "$headers"/*.h "$headers"/arch/*/*.h 2>/dev/null |
    sed -n -e 's/^[[:space:]]*#[[:space:]]*define[[:space:]]\{1,\}\([A-Za-z_][A-Za-z0-9_]*\).*/\1/p' \
           -e 's/^[[:space:]]\{1,\}\([A-Z_][A-Z0-9_]*\)[[:space:]]*=.*/\1/p' | sort -u)

has_name() { printf '%s\n' "$lightc_names" | grep -qx "$1"; }

found=0
say() { echo "lightbox_sys.h: $*; take lightc's and delete it (ROADMAP L.1)"; found=$((found + 1)); }

# The calls lightbox_sys.h makes, by its numbers and by lightc's
calls=$(grep -o -E 'lc_syscall[0-6]\((LB_SYS|SYS)_[a-z0-9_]+' "$sys" | sed -E 's/.*SYS_//' | sort -u)
for call in $calls; do
    by=$(printf '%s\n' "$kernel_calls" |
        awk -v c="$call" '{ for (i = 2; i <= NF; i++) if ($i == c) { print $1; break } }' | tr '\n' ' ')
    [ -z "$by" ] || say "the call $call, which lightc's ${by% } wraps"
done

for nr in $(sed -n 's/^#define LB_SYS_\([a-z0-9_]*\).*/\1/p' "$sys" | sort -u); do
    ! has_name "SYS_$nr" || say "the number LB_SYS_$nr, which lightc has as SYS_$nr"
done

for c in $(sed -n 's/^#define LB_\([A-Z][A-Z0-9_]*\).*/\1/p' "$sys" | grep -v '^SYS_' | sort -u); do
    if has_name "$c"; then
        say "the constant LB_$c, which lightc has as $c"
    elif has_name "LC_$c"; then
        say "the constant LB_$c, which lightc has as LC_$c"
    elif [ "${c#E}" != "$c" ] && has_name "LC_ERR_${c#E}"; then
        say "the errno LB_$c, which lightc has as LC_ERR_${c#E}"
    fi
done

for s in $(sed -n 's/^struct lb_\([a-z0-9_]*\) {.*/\1/p' "$sys" | sort -u); do
    ! grep -q "^lc_$s size " "$layout" || say "struct lb_$s, which lightc has as lc_$s"
done

[ "$found" -eq 0 ] || exit 1
echo "  SYSLIGHTC lightbox_sys.h holds nothing lightc has: $(printf '%s\n' $calls | grep -c .) calls, of $rows functions of lightc's kernel layer"
