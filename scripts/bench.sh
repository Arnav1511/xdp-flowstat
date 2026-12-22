#!/usr/bin/env bash
# Throughput rig: how many packets per second does veth-fs0 receive, and what
# does it cost, with xdp_flowstat detached, attached in generic mode, and
# attached in native mode?
#
#   make build && make up
#   sudo ./scripts/bench.sh [-d SECONDS] [-r RUNS] [-s PKT_SIZE]
#
# Traffic: the in-kernel pktgen module, driven from inside netns `flowstat`,
# transmitting on veth-fs1. Every frame arrives on veth-fs0's ingress, where
# the program attaches. pktgen is chosen over a userspace sender because it
# builds packets in the kernel, so the sender is cheap enough that the
# receive path -- the thing being measured -- is the bottleneck.
#
# What the numbers mean (read before quoting any of them):
#   * pktgen runs on one CPU, and on veth the receive path runs on the CPU
#     that sent the packet. So "rx pps" is what ONE core can push through
#     send + receive. It is a relative comparison between modes on this
#     machine, not a NIC line-rate figure.
#   * "native" here is veth's own XDP implementation (veth has ndo_bpf). It
#     is real driver-mode XDP, but on a software device: no DMA, no RX ring.
#   * ns/pkt comes from kernel.bpf_stats_enabled, which itself adds a little
#     per-invocation overhead, so it is measured in a separate pass from the
#     throughput runs, which run with stats off.
#
# Bounded by construction: pktgen is always given a finite packet count,
# calibrated per mode to last about SECONDS, so the flood ends by itself even
# if this script is killed.
#
# Safety: only ever touches veth-fs0 / veth-fs1 / netns flowstat, created by
# scripts/veth-up.sh. The destination is 10.200.0.1, an address local to this
# host, and every source is inside 10.200.0.0/24, so neither the flood nor any
# ICMP reply can be routed out of a real interface -- which matters because
# hosts running Docker usually have net.ipv4.ip_forward=1.
set -euo pipefail
cd "$(dirname "$0")/.." || exit 1

NS=flowstat
RX_IF=veth-fs0
TX_IF=veth-fs1
DST_IP=10.200.0.1
SRC_MIN=10.200.0.2
SRC_MAX=10.200.0.254
PG=/proc/net/pktgen
BIN=./bin/flowstat
METRICS_ADDR=127.0.0.1:2199
# Last CPU: device interrupts and housekeeping tend to land on CPU 0.
PG_CPU=$(($(nproc) - 1))
CALIBRATE=50000
MAX_COUNT=100000000

DURATION=5
RUNS=3
PKT_SIZE=64

while getopts "d:r:s:h" opt; do
	case "$opt" in
	d) DURATION=$OPTARG ;;
	r) RUNS=$OPTARG ;;
	s) PKT_SIZE=$OPTARG ;;
	*) sed -n '2,36p' "$0"; exit 0 ;;
	esac
done

die() { echo "bench: $*" >&2; exit 1; }

# --- preconditions ----------------------------------------------------------
[ "$(id -u)" -eq 0 ] || die "needs root (pktgen, XDP attach, bpf_stats)"
[ -x "$BIN" ] || die "$BIN not found; run make build first"
ip link show "$RX_IF" &>/dev/null || die "$RX_IF missing; run make up first"
ip netns exec "$NS" ip link show "$TX_IF" &>/dev/null || die "$TX_IF missing in netns $NS; run make up"

# Belt and braces on top of the reasoning above: the route to the destination
# must be local, and the route back to the sources must be via veth-fs0.
ip route get "$DST_IP" | grep -q '^local ' || die "$DST_IP is not a local address; refusing"
ip route get "$SRC_MAX" | grep -q "dev $RX_IF" || die "replies to $SRC_MAX would not leave via $RX_IF; refusing"

if ip link show "$RX_IF" | grep -q 'xdp'; then
	die "$RX_IF already has an XDP program attached; detach it first"
fi

modprobe pktgen
RX_MAC=$(cat /sys/class/net/$RX_IF/address)
STATS_WAS=$(sysctl -n kernel.bpf_stats_enabled)
FLOWSTAT_PID=
LOG=$(mktemp)

cleanup() {
	ip netns exec "$NS" sh -c "echo stop > $PG/pgctrl" 2>/dev/null || true
	if [ -n "$FLOWSTAT_PID" ]; then
		kill "$FLOWSTAT_PID" 2>/dev/null || true
		wait "$FLOWSTAT_PID" 2>/dev/null || true
	fi
	sysctl -qw kernel.bpf_stats_enabled="$STATS_WAS" || true
	rm -f "$LOG"
}
trap cleanup EXIT

# --- pktgen ------------------------------------------------------------------
pg() { ip netns exec "$NS" sh -c "echo '$2' > $PG/$1"; }

# DO NOT REMOVE. By default pktgen keeps its own reference to every skb it
# sends. Generic XDP on the receiving end of a veth then gets a shared skb, and
# on a 7.0 kernel that takes the whole machine down within 1,000 packets
# (reproduced on throwaway VMs; detached and native mode survive, and so does
# generic with !SHARED). The likely cause is pskb_expand_head(), which has a
# BUG_ON for shared skbs. Received traffic is not shared like this, so it is a
# hazard of the generator, not of the XDP program.
#
# A kernel whose pktgen has no SHARED flag cannot turn the behaviour off, so
# refuse to run there rather than risk it.
unshare_skbs() {
	local dev="$PG/$TX_IF"
	ip netns exec "$NS" grep -q 'Flags:.*SHARED' "$dev" ||
		die "this kernel's pktgen has no SHARED flag; generic XDP could crash the machine"
	pg "$TX_IF" "flag !SHARED"
	if ip netns exec "$NS" grep -q 'Flags:.*SHARED' "$dev"; then
		die "could not clear pktgen's SHARED flag; refusing to run"
	fi
}

pktgen_setup() {
	pg "kpktgend_$PG_CPU" "rem_device_all"
	pg "kpktgend_$PG_CPU" "add_device $TX_IF"
	pg "$TX_IF" "pkt_size $PKT_SIZE"
	# veth may modify the skb it is handed, so pktgen must not reuse one.
	pg "$TX_IF" "clone_skb 0"
	pg "$TX_IF" "delay 0"
	unshare_skbs
	pg "$TX_IF" "dst $DST_IP"
	pg "$TX_IF" "dst_mac $RX_MAC"
	# A spread of sources, so the per-source map does lookups and updates
	# across ~250 keys rather than hammering one entry. Stays below the
	# default map size: this measures steady-state cost, not eviction.
	pg "$TX_IF" "src_min $SRC_MIN"
	pg "$TX_IF" "src_max $SRC_MAX"
	pg "$TX_IF" "flag IPSRC_RND"
	pg "$TX_IF" "udp_dst_min 9"      # discard; no listener, ICMP rate-limited
	pg "$TX_IF" "udp_dst_max 9"
}

# --- measurement ------------------------------------------------------------
cpu_snapshot() { awk '/^cpu /{print $2+$3+$4+$5+$6+$7+$8+$9, $5+$6, $8}' /proc/stat; }
# Send exactly $1 packets; returns when they are sent. Sets ELAPSED_NS.
send() {
	local t0
	pg "$TX_IF" "count $1"
	t0=$(date +%s%N)
	pg pgctrl start
	ELAPSED_NS=$(($(date +%s%N) - t0))
	ip netns exec "$NS" grep -q 'Result: OK' "$PG/$TX_IF" || die "pktgen did not complete"
}

# Set COUNT so a window at the current mode's speed lasts about DURATION.
calibrate() {
	send "$CALIBRATE"
	send "$((CALIBRATE * 10))"   # second, longer pass: the first is warm-up
	COUNT=$((CALIBRATE * 10 * DURATION * 1000 / (ELAPSED_NS / 1000000)))
	[ "$COUNT" -le "$MAX_COUNT" ] || COUNT=$MAX_COUNT
}

rx_packets() { cat /sys/class/net/$RX_IF/statistics/rx_packets; }
rx_dropped() { cat /sys/class/net/$RX_IF/statistics/rx_dropped; }

# One timed window. Prints: rx_pps drop_pps busy_pct softirq_pct
measure() {
	local r0 d0 r1 d1 c0 c1
	r0=$(rx_packets); d0=$(rx_dropped); c0=$(cpu_snapshot)
	send "$COUNT"
	c1=$(cpu_snapshot); r1=$(rx_packets); d1=$(rx_dropped)
	# shellcheck disable=SC2086
	set -- $c0 $c1
	awk -v r=$((r1 - r0)) -v d=$((d1 - d0)) -v ns="$ELAPSED_NS" \
	    -v tot=$(($4 - $1)) -v idle=$(($5 - $2)) -v sirq=$(($6 - $3)) \
	    'BEGIN { t = ns / 1e9; printf "%d %d %.1f %.1f\n", r/t, d/t, 100*(tot-idle)/tot, 100*sirq/tot }'
}

attach() {
	"$BIN" -iface "$RX_IF" -mode "$1" -metrics-addr "$METRICS_ADDR" >"$LOG" 2>&1 &
	FLOWSTAT_PID=$!
	for _ in $(seq 50); do
		grep -q "attached xdp_flowstat" "$LOG" && return 0
		kill -0 "$FLOWSTAT_PID" 2>/dev/null || break
		sleep 0.1
	done
	cat "$LOG" >&2
	FLOWSTAT_PID=
	return 1
}

detach() {
	kill "$FLOWSTAT_PID"; wait "$FLOWSTAT_PID" 2>/dev/null || true
	FLOWSTAT_PID=
}

# ns per program invocation, from the kernel's own accounting.
prog_ns() {
	bpftool prog show name xdp_flowstat 2>/dev/null |
		awk '{for (i = 1; i < NF; i++) { if ($i == "run_time_ns") t = $(i+1); if ($i == "run_cnt") c = $(i+1) }}
		     END { if (c > 0) printf "%.1f", t / c; else printf "n/a" }'
}

median() { sort -g | awk '{a[NR] = $1} END { print (NR % 2) ? a[(NR+1)/2] : (a[NR/2] + a[NR/2+1]) / 2 }'; }
spread() { sort -g | awk 'NR == 1 {lo = $1} {hi = $1} END { printf "%s-%s", lo, hi }'; }

# --- run ----------------------------------------------------------------------
GOV=$(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor 2>/dev/null || echo unknown)
CPU=$(awk -F': ' '/model name/{print $2; exit}' /proc/cpuinfo)
DRV=$(ethtool -i "$RX_IF" 2>/dev/null | awk '/^driver/{print $2}')

echo "# xdp-flowstat bench -- $(date -u +%Y-%m-%dT%H:%MZ)"
echo "# kernel:   $(uname -r)"
echo "# cpu:      $CPU ($(nproc) CPUs, governor $GOV)"
echo "# rx dev:   $RX_IF (driver $DRV), pktgen on $TX_IF, CPU $PG_CPU"
echo "# traffic:  UDP, ${PKT_SIZE}B frames, ~250 random sources in 10.200.0.0/24"
echo "# windows:  $RUNS x ${DURATION}s per mode, median (min-max)"
echo "# command:  sudo ./scripts/bench.sh -d $DURATION -r $RUNS -s $PKT_SIZE"
echo

pktgen_setup
sysctl -qw kernel.bpf_stats_enabled=0

echo "| mode | attach | rx pps, median (min-max) | rx drop pps | CPU busy % (all $(nproc)) | softirq % | prog ns/pkt |"
echo "|---|---|---|---|---|---|---|"

for mode in detached generic native; do
	results=()
	nspkt="-"
	attach_note="-"

	if [ "$mode" != detached ]; then
		if ! attach "$mode"; then
			echo "| $mode | **attach failed** (see stderr) | - | - | - | - | - |"
			continue
		fi
		attach_note=$(ip -d link show "$RX_IF" | grep -oE 'xdp(generic|drv)?' | head -1)
	fi

	calibrate
	for _ in $(seq "$RUNS"); do
		results+=("$(measure)")
	done

	if [ "$mode" != detached ]; then
		# Separate, shorter pass with stats on: the throughput above was
		# measured without their overhead.
		sysctl -qw kernel.bpf_stats_enabled=1
		measure >/dev/null
		nspkt=$(prog_ns)
		sysctl -qw kernel.bpf_stats_enabled=0
		detach
	fi

	col() { printf '%s\n' "${results[@]}" | awk -v c="$1" '{print $c}'; }
	printf '| %s | %s | %s (%s) | %s | %s | %s | %s |\n' \
		"$mode" "$attach_note" \
		"$(col 1 | median)" "$(col 1 | spread)" \
		"$(col 2 | median)" \
		"$(col 3 | median)" "$(col 4 | median)" "$nspkt"
done
