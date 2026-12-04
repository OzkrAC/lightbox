#!/usr/bin/env bash
#
# The program as it is built (ROADMAP U.5 and P.1). Unprivileged; it runs
# nothing.
#
#   tests/binary.sh <lightbox> <object>...     the program and its objects
#   V=1 tests/binary.sh ...                    show the output of every case
#
# readelf reads the program's headers and the objects' symbols. It reads an
# ELF file of either architecture, so the suite also checks a lightbox built
# for another one, which this machine cannot run. READELF names another
# readelf; without one, every case is skipped.
#
# The case runner (check, xfail, summary) is tests/lib.sh.

set -u

BIN=${1:-}
if [ -z "$BIN" ] || [ ! -f "$BIN" ]; then
    echo "binary: ${BIN:-no program was given, and it} is not a file; run make first" >&2
    exit 2
fi
shift
OBJECTS=("$@")
READELF=${READELF:-readelf}

. "$(dirname "$0")/lib.sh"

have_readelf() {
    command -v "$READELF" >/dev/null 2>&1 && return 0
    echo "$READELF is not installed"
    return 77
}

# A static PIE: of type DYN, which the kernel loads at an address of its
# choosing, different at every start, with no program interpreter and no
# shared library. lightc's _start_pie relocates it before anything else runs.
t_static_pie() {
    have_readelf || return
    local header segments dynamic
    header=$("$READELF" -hW "$BIN") && segments=$("$READELF" -lW "$BIN") &&
        dynamic=$("$READELF" -dW "$BIN") || return 1
    grep -E '^ +Type: +DYN ' <<<"$header" ||
        { echo "the program is not of type DYN:"; grep -E '^ +Type:' <<<"$header"; return 1; }
    if grep -E '^ +INTERP ' <<<"$segments"; then echo "the program names a program interpreter"; return 1; fi
    if grep -E '\(NEEDED\)' <<<"$dynamic"; then echo "the program needs a shared library"; return 1; fi
    grep -E '\(FLAGS_1\).* PIE' <<<"$dynamic" ||
        { echo "the program's dynamic section does not say it is a PIE:"; printf '%s\n' "$dynamic"; return 1; }
}

# No segment is writable and executable at once, and the stack is not
# executable: lightc's linker script gives the program a GNU_STACK of RW.
t_no_writable_code() {
    have_readelf || return
    local segments
    segments=$("$READELF" -lW "$BIN") || return 1
    grep -E '^ +GNU_STACK .* RW +0x' <<<"$segments" ||
        { echo "no GNU_STACK of RW, without E:"; printf '%s\n' "$segments"; return 1; }
    if grep -E '^ +LOAD .* RWE +0x' <<<"$segments"; then echo "a segment is writable and executable"; return 1; fi
}

# A GNU build ID, a SHA-1 of the program, which says which build it is. The
# .deb's package of debugging symbols files them under it, and a debugger
# looks for them there.
t_build_id() {
    have_readelf || return
    local notes
    notes=$("$READELF" -nW "$BIN") || return 1
    grep -E '(^|[[:space:]])Build ID: [0-9a-f]{40}$' <<<"$notes" ||
        { echo "no build ID of 40 hex digits:"; printf '%s\n' "$notes"; return 1; }
}

# The stack protector, in every object of lightbox's. With
# -fstack-protector-strong a function that keeps an array, or a local whose
# address it takes, checks a canary before it returns, and calls
# __stack_chk_fail, which lightc defines, if the canary was overwritten.
# Every object of lightbox's has such a function, so each refers to
# __stack_chk_fail. The program is stripped, so its objects are what show it.
t_stack_protector() {
    have_readelf || return
    [ "${#OBJECTS[@]}" -gt 0 ] || { echo "no object was given"; return 1; }
    local o bad=0
    for o in "${OBJECTS[@]}"; do
        "$READELF" -sW "$o" | grep -qE ' UND __stack_chk_fail$' && continue
        echo "$o refers to no __stack_chk_fail"
        bad=1
    done
    return $bad
}

check 'lightbox is a static PIE: of type DYN, with no interpreter and no shared library' t_static_pie
check 'no segment of lightbox is writable and executable, and its stack is not executable' t_no_writable_code
check 'lightbox has a build ID, a SHA-1 of 40 hex digits' t_build_id
check 'every object of lightbox is built with the stack protector' t_stack_protector

summary binary
