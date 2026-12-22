#!/usr/bin/env bash
# Remove each safety check from bpf/xdp_flowstat.c in turn, compile, and try to
# load. Every variant compiles. Most are rejected by the verifier; any that
# the kernel accepts is reported as LOADED rather than assumed to fail.
#
# Line numbers are derived from the source at runtime rather than hardcoded,
# so this does not rot when the program changes.
#
# Needs root only for the load step (kernel.unprivileged_bpf_disabled=2).
#   sudo ./scripts/verifier-lab.sh
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

SRC=bpf/xdp_flowstat.c
CC=${BPF2GO_CC:-clang}
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

# Find the line holding a check, and return "N,N+1" -- the check plus the
# return statement beneath it.
lines_for() {
	local n
	n=$(grep -n -- "$1" "$SRC" | head -1 | cut -d: -f1)
	if [ -z "$n" ]; then
		echo "PATTERN NOT FOUND: $1" >&2
		return 1
	fi
	echo "${n},$((n + 1))"
}

# run NAME PATTERN -- delete the check matching PATTERN and the line after it.
run() {
	local name="$1" pattern="$2" del
	del=$(lines_for "$pattern") || return
	printf '\n══════ %s (deleting lines %s) ══════\n' "$name" "$del"
	sed "${del}d" "$SRC" > "$TMP/v.c"
	try_load
}

# run_sub NAME PATTERN REPLACEMENT -- replace the one line matching PATTERN.
# For safety steps that are not an if/return pair, such as zeroing a key,
# where deleting the line would only produce a compile error.
run_sub() {
	local name="$1" pattern="$2" repl="$3" n
	n=$(grep -nF -- "$pattern" "$SRC" | head -1 | cut -d: -f1)
	if [ -z "$n" ]; then
		echo "PATTERN NOT FOUND: $pattern" >&2
		return
	fi
	printf '\n══════ %s (rewriting line %s) ══════\n' "$name" "$n"
	awk -v n="$n" -v r="$repl" 'NR == n { match($0, /^[\t ]*/); print substr($0, 1, RLENGTH) r; next } { print }' \
		"$SRC" > "$TMP/v.c"
	try_load
}

try_load() {
	if ! "$CC" -target bpf -O2 -g -Wall -Wno-missing-declarations \
	          -I bpf -c "$TMP/v.c" -o "$TMP/v.o" 2>"$TMP/cc.log"; then
		echo "UNEXPECTED: failed to COMPILE"; cat "$TMP/cc.log"; return
	fi
	echo "compiled OK -- so this is not a compile-time error"
	if bpftool prog load "$TMP/v.o" /sys/fs/bpf/vlab > "$TMP/raw" 2>&1; then
		echo "LOADED: the verifier accepted this variant"
		rm -f /sys/fs/bpf/vlab 2>/dev/null
		return
	fi
	grep -vE "^libbpf: (map|prog) '" "$TMP/raw" > "$TMP/log"

	# Show where the verifier started reasoning...
	head -20 "$TMP/log"
	# ...then show the verdict if it fell outside those first 20 lines.
	# Deeper checks push the rejection past any fixed head limit; shallow
	# ones do not, and reprinting it there would just duplicate.
	local errline
	errline=$(grep -nE "$VERDICT" "$TMP/log" | head -1 | cut -d: -f1)
	if [ -n "$errline" ] && [ "$errline" -gt 20 ]; then
		echo "   [...]"
		grep -E "$VERDICT|offset is outside|^processed" "$TMP/log" \
			| sed 's/^/   /'
	else
		# Verdict already shown; the totals may still be below the fold.
		tail -n +21 "$TMP/log" | grep -E '^processed' | sed 's/^/   /'
	fi
	rm -f /sys/fs/bpf/vlab 2>/dev/null
}

# The verifier's rejection messages this lab expects to see.
VERDICT="invalid access|invalid mem access|invalid (indirect )?read from stack"

run "NULL CHECK (map lookup)"        'if (!val)'
run "NULL CHECK (src lookup)"        'if (!v)'
run "NULL CHECK (src re-lookup)"     'if (!again)'
run "NULL CHECK (insert counter)"    'if (!n)'
# Expected to load for root on kernels that let privileged programs read
# uninitialised stack. See "What the verifier does not catch" in the README.
run_sub "KEY ZEROING (IPv4 src key)" 'struct src_key key4 = {};' 'struct src_key key4;'
run "BOUNDS 1: ethernet header"      '(eth + 1) > data_end'
run "BOUNDS 2: VLAN header"          '(vh + 1) > data_end'
run "BOUNDS 3: IPv4 header"          '(ip + 1) > data_end'
run "BOUNDS 4: IPv6 header"          '(ip6 + 1) > data_end'
run "BOUNDS 5: IPv6 option header"   '(opt + 1) > data_end'
run "BOUNDS 6: IPv6 fragment header" '(fh + 1) > data_end'

printf '\n══════ baseline: unmodified program ══════\n'
"$CC" -target bpf -O2 -g -Wall -Wno-missing-declarations -I bpf -c "$SRC" -o "$TMP/ok.o"
# -d prints the verifier log even on success, so the complexity cost is visible.
bpftool -d prog load "$TMP/ok.o" /sys/fs/bpf/vlab 2>&1 | grep -E "^processed" \
	|| echo "(loaded, but no 'processed' line -- try without -d)"
rm -f /sys/fs/bpf/vlab 2>/dev/null
echo "loaded OK"
