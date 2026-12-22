package main

import (
	"errors"
	"strings"
	"testing"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

// fakeSource stands in for the BPF map so the collector can be exercised
// without a kernel, root, or an attached program.
type fakeSource struct {
	vals [slotMax]uint64
	ins  uint64
	err  error
}

func (f fakeSource) counters() ([slotMax]uint64, error) { return f.vals, f.err }
func (f fakeSource) inserts() (uint64, error)           { return f.ins, f.err }

const header = `# HELP xdp_flowstat_packets_total Ingress packets observed by the XDP program, by address family and IP protocol.
# TYPE xdp_flowstat_packets_total counter
`

// expose renders the expected exposition. Prometheus sorts by label values,
// so the order is (family, protocol) ascending: ipv4, ipv6, non_ip.
func expose(v4tcp, v4udp, v4icmp, v4other, v6tcp, v6udp, v6icmp, v6other, nonip string) string {
	return header +
		`xdp_flowstat_packets_total{family="ipv4",protocol="icmp"} ` + v4icmp + "\n" +
		`xdp_flowstat_packets_total{family="ipv4",protocol="other"} ` + v4other + "\n" +
		`xdp_flowstat_packets_total{family="ipv4",protocol="tcp"} ` + v4tcp + "\n" +
		`xdp_flowstat_packets_total{family="ipv4",protocol="udp"} ` + v4udp + "\n" +
		`xdp_flowstat_packets_total{family="ipv6",protocol="icmp"} ` + v6icmp + "\n" +
		`xdp_flowstat_packets_total{family="ipv6",protocol="other"} ` + v6other + "\n" +
		`xdp_flowstat_packets_total{family="ipv6",protocol="tcp"} ` + v6tcp + "\n" +
		`xdp_flowstat_packets_total{family="ipv6",protocol="udp"} ` + v6udp + "\n" +
		`xdp_flowstat_packets_total{family="non_ip",protocol="other"} ` + nonip + "\n"
}

func TestCollectorExposition(t *testing.T) {
	tests := []struct {
		name string
		src  fakeSource
		want string
	}{
		{
			name: "all zero",
			src:  fakeSource{},
			want: expose("0", "0", "0", "0", "0", "0", "0", "0", "0"),
		},
		{
			name: "ipv4 and non-ip only, as on a quiet veth",
			src: fakeSource{vals: [slotMax]uint64{
				slotV4ICMP: 5, slotNonIP: 2,
			}},
			want: expose("0", "0", "5", "0", "0", "0", "0", "0", "2"),
		},
		{
			name: "both families populated",
			src: fakeSource{vals: [slotMax]uint64{
				slotV4TCP: 2, slotV4UDP: 7, slotV4ICMP: 15, slotV4Other: 1,
				slotV6TCP: 3, slotV6UDP: 4, slotV6ICMP: 9, slotV6Other: 6,
				slotNonIP: 11,
			}},
			want: expose("2", "7", "15", "1", "3", "4", "9", "6", "11"),
		},
		{
			// Per-CPU sums can exceed 2^53, where float64 stops being exact.
			// Prometheus values are float64, so this is a real ceiling.
			name: "large values survive the float64 conversion",
			src:  fakeSource{vals: [slotMax]uint64{slotV6TCP: 1 << 52}},
			want: expose("0", "0", "0", "0", "4.503599627370496e+15", "0", "0", "0", "0"),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := newCollector(tt.src)
			// Filtered to the protocol series: these nine are the
			// cardinality contract, and Stage 6 must not change them.
			if err := testutil.CollectAndCompare(c, strings.NewReader(tt.want),
				"xdp_flowstat_packets_total"); err != nil {
				t.Errorf("unexpected exposition:\n%v", err)
			}
		})
	}
}

// A failed map read must surface as a scrape error, not as silent zeroes.
func TestCollectorReportsReadError(t *testing.T) {
	c := newCollector(fakeSource{err: errors.New("boom")})

	err := testutil.CollectAndCompare(c, strings.NewReader(header), "xdp_flowstat_packets_total")
	if err == nil {
		t.Fatal("expected an error from the scrape, got nil")
	}
	if !strings.Contains(err.Error(), "boom") {
		t.Errorf("error should mention the underlying cause, got: %v", err)
	}
}

// The insert counter is one unlabelled series, and the whole exposition is
// exactly 9 + 1 series no matter what the per-source map holds.
func TestCollectorInsertsAndCardinality(t *testing.T) {
	c := newCollector(fakeSource{ins: 1234})

	const want = `# HELP xdp_flowstat_src_inserts_total Source addresses inserted into the per-source LRU map, including re-inserts after eviction.
# TYPE xdp_flowstat_src_inserts_total counter
xdp_flowstat_src_inserts_total 1234
`
	if err := testutil.CollectAndCompare(c, strings.NewReader(want), "xdp_flowstat_src_inserts_total"); err != nil {
		t.Errorf("unexpected exposition:\n%v", err)
	}
	if n := testutil.CollectAndCount(c); n != slotMax+1 {
		t.Errorf("collector exports %d series, want %d (9 protocol + 1 insert counter)", n, slotMax+1)
	}
}

// Guards against slotLabels drifting out of sync with the SLOT_* defines in
// bpf/xdp_flowstat.c if a slot is added.
func TestSlotLabelsComplete(t *testing.T) {
	seen := map[string]bool{}
	for i, l := range slotLabels {
		if l.family == "" || l.protocol == "" {
			t.Errorf("slot %d has an empty label: %+v", i, l)
		}
		key := l.family + "/" + l.protocol
		if seen[key] {
			t.Errorf("slot %d duplicates label pair %s", i, key)
		}
		seen[key] = true
	}
}

// TestSlotCountMatchesBPFMap closes the one place C and Go can silently
// disagree: SLOT_MAX in bpf/xdp_flowstat.c and slotMax here.
//
// loadFlowstat() parses the ELF that bpf2go embedded at build time. It makes no
// bpf() syscall, so this needs no kernel, no root and no attached program --
// but the map definition it reads is the real compiled one. Add a slot to the C
// without adding it here (or vice versa) and this fails.
func TestSlotCountMatchesBPFMap(t *testing.T) {
	spec, err := loadFlowstat()
	if err != nil {
		t.Fatalf("load embedded collection spec: %v", err)
	}

	m, ok := spec.Maps["proto_count"]
	if !ok {
		t.Fatal("compiled object has no map named proto_count")
	}

	if m.MaxEntries != slotMax {
		t.Errorf("SLOT_MAX in bpf/xdp_flowstat.c is %d, slotMax in Go is %d -- they must match",
			m.MaxEntries, slotMax)
	}
	if got := len(slotLabels); got != int(m.MaxEntries) {
		t.Errorf("slotLabels has %d entries, BPF map has %d", got, m.MaxEntries)
	}

	// The Go side reads each value as a uint64 out of a per-CPU slice.
	if m.ValueSize != 8 {
		t.Errorf("map value is %d bytes, Go reads uint64 (8)", m.ValueSize)
	}
	if m.KeySize != 4 {
		t.Errorf("map key is %d bytes, Go writes uint32 (4)", m.KeySize)
	}
}

// The per-source map is read by Go types that must match the C structs byte
// for byte, and its type decides the read path (per-CPU values, batch lookup).
// Like TestSlotCountMatchesBPFMap this parses the embedded ELF only.
func TestSourceMapsMatchGo(t *testing.T) {
	spec, err := loadFlowstat()
	if err != nil {
		t.Fatalf("load embedded collection spec: %v", err)
	}

	src, ok := spec.Maps["src_count"]
	if !ok {
		t.Fatal("compiled object has no map named src_count")
	}
	if src.Type != ebpf.LRUCPUHash {
		t.Errorf("src_count is %v, want LRUCPUHash (BPF_MAP_TYPE_LRU_PERCPU_HASH)", src.Type)
	}
	if want := uint32(unsafe.Sizeof(srcKey{})); src.KeySize != want {
		t.Errorf("src_count key is %d bytes, Go srcKey is %d", src.KeySize, want)
	}
	if want := uint32(unsafe.Sizeof(flowstatSrcVal{})); src.ValueSize != want {
		t.Errorf("src_count value is %d bytes, Go flowstatSrcVal is %d", src.ValueSize, want)
	}
	if src.MaxEntries != defaultSrcMapSize {
		t.Errorf("compiled-in src_count size %d differs from -src-map-size default %d",
			src.MaxEntries, defaultSrcMapSize)
	}

	ins, ok := spec.Maps["src_inserts"]
	if !ok {
		t.Fatal("compiled object has no map named src_inserts")
	}
	if ins.Type != ebpf.PerCPUArray || ins.MaxEntries != 1 || ins.ValueSize != 8 {
		t.Errorf("src_inserts is %v/%d entries/%d-byte values, want PerCPUArray/1/8",
			ins.Type, ins.MaxEntries, ins.ValueSize)
	}
}
