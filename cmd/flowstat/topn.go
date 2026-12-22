package main

import (
	"cmp"
	"container/heap"
	"errors"
	"fmt"
	"net/netip"
	"syscall"

	"github.com/cilium/ebpf"
)

// srcKey mirrors struct src_key in bpf/xdp_flowstat.c: 16 bytes of address
// in network byte order, IPv4 stored IPv4-mapped (::ffff:a.b.c.d).
//
// A byte array rather than the [4]uint32 bpf2go generates: bytes are wire
// order on any host, so conversion is a type cast with no endianness to get
// wrong.
type srcKey [16]byte

// keyFromAddr builds the map key for an address. netip.Addr.As16 already
// produces the IPv4-mapped form for IPv4, which is exactly what the BPF side
// writes.
func keyFromAddr(a netip.Addr) srcKey { return srcKey(a.As16()) }

// addr decodes a key. Unmap turns ::ffff:a.b.c.d back into a 4-byte address
// so IPv4 sources print as 10.0.0.1, not ::ffff:10.0.0.1.
func (k srcKey) addr() netip.Addr { return netip.AddrFrom16(k).Unmap() }

// talker is one source address with its counts summed across CPUs.
type talker struct {
	Addr    netip.Addr `json:"addr"`
	Packets uint64     `json:"packets"`
	Bytes   uint64     `json:"bytes"`
}

// rankBy selects the primary sort key for top-N.
type rankBy int

const (
	byPackets rankBy = iota
	byBytes
)

// less reports whether a ranks strictly below b. Ties on the primary key
// fall to the other counter, then to the address, so the output is a total
// order: the same map contents always produce the same top-N. Without the
// address tie-break, two equal sources could swap rank between scrapes.
func less(a, b talker, by rankBy) bool {
	pa, sa, pb, sb := a.Packets, a.Bytes, b.Packets, b.Bytes
	if by == byBytes {
		pa, sa, pb, sb = sa, pa, sb, pb
	}
	if c := cmp.Compare(pa, pb); c != 0 {
		return c < 0
	}
	if c := cmp.Compare(sa, sb); c != 0 {
		return c < 0
	}
	// Lower address ranks higher, so it is "greater" here.
	return a.Addr.Compare(b.Addr) > 0
}

// minHeap keeps the n best talkers seen so far with the worst at the root,
// so each new candidate is compared against the root only.
type minHeap struct {
	t  []talker
	by rankBy
}

func (h minHeap) Len() int           { return len(h.t) }
func (h minHeap) Less(i, j int) bool { return less(h.t[i], h.t[j], h.by) }
func (h minHeap) Swap(i, j int)      { h.t[i], h.t[j] = h.t[j], h.t[i] }
func (h *minHeap) Push(x any)        { h.t = append(h.t, x.(talker)) }
func (h *minHeap) Pop() any {
	old := h.t
	x := old[len(old)-1]
	h.t = old[:len(old)-1]
	return x
}

// topN returns the n highest-ranked talkers, best first.
//
// A bounded min-heap: O(M log n) for M map entries and O(n) extra memory,
// rather than sorting all M. With the default 4096 entries either is cheap;
// the heap is what keeps a 1M-entry map from costing a full sort per scrape.
func topN(all []talker, n int, by rankBy) []talker {
	if n <= 0 {
		return []talker{}
	}
	h := &minHeap{t: make([]talker, 0, min(n, len(all))), by: by}
	for _, t := range all {
		if h.Len() < n {
			heap.Push(h, t)
		} else if less(h.t[0], t, by) {
			h.t[0] = t
			heap.Fix(h, 0)
		}
	}
	// Pop yields worst first; fill from the back.
	out := make([]talker, h.Len())
	for i := len(out) - 1; i >= 0; i-- {
		out[i] = heap.Pop(h).(talker)
	}
	return out
}

// readSources reads every entry of the per-source LRU map, summing each
// entry's per-CPU values.
//
// BPF_MAP_LOOKUP_BATCH, not key-by-key iteration. A hash map's "next key"
// walk restarts from the beginning if the current key is deleted under it --
// which on a busy LRU map is routine, since eviction deletes keys -- and a
// restarted walk revisits entries, so a talker could be counted twice. The
// batch cursor is a bucket index, so eviction cannot rewind it. It is still
// not a snapshot: entries in buckets not yet read can change while we read.
func readSources(m *ebpf.Map) ([]talker, error) {
	ncpu, err := ebpf.PossibleCPU()
	if err != nil {
		return nil, err
	}

	var (
		out    []talker
		cursor ebpf.MapBatchCursor
		batch  = 256
	)
	for {
		keys := make([]srcKey, batch)
		vals := make([]flowstatSrcVal, batch*ncpu) // key-major: ncpu values per key

		n, err := m.BatchLookup(&cursor, keys, vals, nil)
		for i := range n {
			t := talker{Addr: keys[i].addr()}
			for _, v := range vals[i*ncpu : (i+1)*ncpu] {
				t.Packets += v.Packets
				t.Bytes += v.Bytes
			}
			out = append(out, t)
		}

		switch {
		case errors.Is(err, ebpf.ErrKeyNotExist):
			return out, nil // reached the end
		case errors.Is(err, syscall.ENOSPC):
			// One hash bucket holds more entries than the batch has room
			// for. The kernel returns nothing and leaves the cursor where it
			// was, so retry the same bucket with a bigger batch.
			batch *= 2
		case err != nil:
			return nil, fmt.Errorf("batch lookup: %w", err)
		}
	}
}

// readInserts sums the single-slot per-CPU insert counter.
func readInserts(m *ebpf.Map) (uint64, error) {
	var (
		zero   uint32
		perCPU []uint64
		total  uint64
	)
	if err := m.Lookup(&zero, &perCPU); err != nil {
		return 0, err
	}
	for _, v := range perCPU {
		total += v
	}
	return total, nil
}
