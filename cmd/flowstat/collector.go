package main

import (
	"fmt"

	"github.com/cilium/ebpf"
	"github.com/prometheus/client_golang/prometheus"
)

// slotLabels maps a slot index to its Prometheus label values. Index order
// must match the SLOT_* defines in bpf/xdp_flowstat.c.
//
// Cardinality is fixed at 9 series. That is deliberate: per-source counts live
// in an LRU map and are served as JSON on /topn, never as a label per address.
var slotLabels = [slotMax]struct{ family, protocol string }{
	slotV4TCP:   {"ipv4", "tcp"},
	slotV4UDP:   {"ipv4", "udp"},
	slotV4ICMP:  {"ipv4", "icmp"},
	slotV4Other: {"ipv4", "other"},
	slotV6TCP:   {"ipv6", "tcp"},
	slotV6UDP:   {"ipv6", "udp"},
	slotV6ICMP:  {"ipv6", "icmp"},
	slotV6Other: {"ipv6", "other"},
	slotNonIP:   {"non_ip", "other"},
}

// counterSource is the collector's view of the BPF map. An interface rather
// than *ebpf.Map so the collector can be tested without a kernel.
type counterSource interface {
	counters() ([slotMax]uint64, error)
	inserts() (uint64, error)
}

// mapSource reads the real per-CPU maps. It satisfies both counterSource
// (for /metrics) and sourceReader (for /topn).
type mapSource struct{ protos, srcs, insertsMap *ebpf.Map }

func (s mapSource) counters() ([slotMax]uint64, error) { return readCounters(s.protos) }
func (s mapSource) inserts() (uint64, error)           { return readInserts(s.insertsMap) }
func (s mapSource) sources() ([]talker, error)         { return readSources(s.srcs) }

// collector implements prometheus.Collector.
//
// The map is read inside Collect, i.e. on scrape, rather than copied into a
// gauge by a background ticker. Two reasons: no scrape ever sees data staler
// than the scrape itself, and no work happens when nobody is asking.
type collector struct {
	src     counterSource
	desc    *prometheus.Desc
	inserts *prometheus.Desc
}

func newCollector(src counterSource) *collector {
	return &collector{
		src: src,
		desc: prometheus.NewDesc(
			"xdp_flowstat_packets_total",
			"Ingress packets observed by the XDP program, by address family and IP protocol.",
			[]string{"family", "protocol"},
			nil,
		),
		// One series, no labels: cardinality stays fixed at 9 + 1. Its rate
		// is the number of *new* sources per second entering the LRU map. A
		// steep rise while /topn stays stable means sources are arriving and
		// being evicted without ever accumulating traffic -- the signature
		// of a spoofed-source flood.
		inserts: prometheus.NewDesc(
			"xdp_flowstat_src_inserts_total",
			"Source addresses inserted into the per-source LRU map, including re-inserts after eviction.",
			nil, nil,
		),
	}
}

func (c *collector) Describe(ch chan<- *prometheus.Desc) {
	ch <- c.desc
	ch <- c.inserts
}

func (c *collector) Collect(ch chan<- prometheus.Metric) {
	totals, err := c.src.counters()
	if err != nil {
		// Surfaces as an error on the scrape rather than silently reporting
		// stale or zero values.
		ch <- prometheus.NewInvalidMetric(c.desc, fmt.Errorf("read bpf map: %w", err))
		return
	}

	for slot, l := range slotLabels {
		// CounterValue, not GaugeValue: these only ever increase, and
		// Prometheus needs to know that to handle resets in rate() correctly.
		ch <- prometheus.MustNewConstMetric(
			c.desc, prometheus.CounterValue, float64(totals[slot]), l.family, l.protocol,
		)
	}

	n, err := c.src.inserts()
	if err != nil {
		ch <- prometheus.NewInvalidMetric(c.inserts, fmt.Errorf("read bpf map: %w", err))
		return
	}
	ch <- prometheus.MustNewConstMetric(c.inserts, prometheus.CounterValue, float64(n))
}
