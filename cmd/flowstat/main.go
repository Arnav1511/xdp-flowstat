// Command flowstat loads an XDP program, attaches it to an interface, counts
// ingress packets by IP protocol, and detaches cleanly on SIGINT/SIGTERM.
//
// Counters by address family and IP protocol are exported as Prometheus
// metrics on /metrics and printed every 2s. Per-source packet and byte counts
// live in a bounded LRU map and are served as a top-N on /topn.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os/signal"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// bpf2go compiles bpf/xdp_flowstat.c with clang and generates Go bindings that
// embed the resulting ELF via go:embed. That is why the built binary needs
// neither clang nor the .o file at runtime -- the bytecode ships inside it.
//
// No -cc flag here on purpose: bpf2go reads $BPF2GO_CC only as the *default*
// for -cc, so a hardcoded "-cc clang" silently overrides it and every machine
// compiles with whatever bare `clang` it has. Unset, it falls back to clang.
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target bpfel -cflags "-O2 -g -Wall -Werror -Wno-missing-declarations" flowstat ../../bpf/xdp_flowstat.c -- -I../../bpf

func main() {
	iface := flag.String("iface", "", "interface to attach XDP to (required)")
	mode := flag.String("mode", "native", "XDP attach mode: native | generic")
	force := flag.Bool("force", false, "allow attaching to the default-route interface (DANGEROUS)")
	addr := flag.String("metrics-addr", ":2112", "listen address for /metrics and /topn")
	srcMapSize := flag.Uint("src-map-size", defaultSrcMapSize, "max source addresses tracked in the LRU map")
	topn := flag.Int("topn", 10, "default number of sources returned by /topn")
	flag.Parse()

	if *srcMapSize < 1 || *srcMapSize > maxSrcMapSize {
		log.Fatalf("-src-map-size must be between 1 and %d, got %d", maxSrcMapSize, *srcMapSize)
	}
	if *topn < 1 {
		log.Fatalf("-topn must be at least 1, got %d", *topn)
	}

	if *iface == "" {
		log.Fatal("-iface is required (try: veth-fs0)")
	}

	// Guard rail: refuse the interface carrying the default route unless
	// explicitly overridden. A faulty XDP program there can drop the traffic
	// carrying your own SSH session.
	if defaultRouteIfaces()[*iface] && !*force {
		log.Fatalf("refusing to attach to %q: it carries the default route. "+
			"Attaching a broken XDP program here can lock you out of this machine. "+
			"Pass -force only if you are certain.", *iface)
	}

	nic, err := net.InterfaceByName(*iface)
	if err != nil {
		log.Fatalf("interface %q: %v", *iface, err)
	}

	var flags link.XDPAttachFlags
	switch *mode {
	case "native":
		flags = link.XDPDriverMode // runs inside the driver, before sk_buff
	case "generic":
		flags = link.XDPGenericMode // runs after sk_buff alloc; testing only
	default:
		log.Fatalf("-mode must be native or generic, got %q", *mode)
	}

	// Pre-5.11 kernels charged BPF memory against RLIMIT_MEMLOCK. On modern
	// kernels this is a harmless no-op, but it keeps the loader portable.
	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatalf("remove memlock rlimit: %v", err)
	}

	objs, err := loadObjects(uint32(*srcMapSize))
	if err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			// %+v prints the full verifier log, not just the last line.
			log.Fatalf("verifier rejected the program:\n%+v", ve)
		}
		log.Fatalf("load objects: %v", err)
	}
	defer objs.Close()
	log.Printf("src_count: LRU, %d entries x %d CPUs preallocated", *srcMapSize, possibleCPUs())

	l, err := link.AttachXDP(link.XDPOptions{
		Program:   objs.XdpFlowstat,
		Interface: nic.Index,
		Flags:     flags,
	})
	if err != nil {
		log.Fatalf("attach to %s in %s mode: %v", *iface, *mode, err)
	}
	defer l.Close() // detaches; also happens if the process dies

	log.Printf("attached xdp_flowstat to %s (ifindex %d) in %s mode", *iface, nic.Index, *mode)
	log.Printf("inspect with: sudo bpftool prog show   |   ip link show %s", *iface)
	log.Printf("Ctrl-C to detach")

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	src := mapSource{protos: objs.ProtoCount, srcs: objs.SrcCount, insertsMap: objs.SrcInserts}
	srv := startMetricsServer(*addr, src, *topn, uint32(*srcMapSize))
	defer func() {
		// Give in-flight scrapes a moment to finish rather than cutting them off.
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			log.Printf("metrics server shutdown: %v", err)
		}
	}()
	log.Printf("serving http://localhost%s/metrics and /topn", *addr)

	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			log.Printf("signal received, detaching from %s", *iface)
			return // runs the deferred l.Close() and objs.Close()

		case <-ticker.C:
			totals, err := readCounters(objs.ProtoCount)
			if err != nil {
				log.Printf("read counters: %v", err)
				continue
			}
			fmt.Printf("v4[tcp=%d udp=%d icmp=%d other=%d]  v6[tcp=%d udp=%d icmp=%d other=%d]  non-ip=%d\n",
				totals[slotV4TCP], totals[slotV4UDP], totals[slotV4ICMP], totals[slotV4Other],
				totals[slotV6TCP], totals[slotV6UDP], totals[slotV6ICMP], totals[slotV6Other],
				totals[slotNonIP])
		}
	}
}

const (
	defaultSrcMapSize = 4096
	// A ceiling so a typo cannot reserve gigabytes: LRU maps preallocate
	// entries x possible CPUs x 16 bytes, so 1M entries on 8 CPUs is
	// already 128 MiB of kernel memory before any per-element overhead.
	maxSrcMapSize = 1 << 20
)

// loadObjects parses the embedded ELF, resizes the per-source map, creates
// the maps, applies CO-RE relocations against this kernel's BTF, and loads the
// program -- which is where the verifier runs.
//
// The resize has to happen on the spec, before load: a BPF map's max_entries
// is fixed when the map is created and cannot be changed afterwards.
func loadObjects(srcMapSize uint32) (*flowstatObjects, error) {
	spec, err := loadFlowstat()
	if err != nil {
		return nil, fmt.Errorf("parse embedded ELF: %w", err)
	}
	spec.Maps["src_count"].MaxEntries = srcMapSize

	var objs flowstatObjects
	if err := spec.LoadAndAssign(&objs, nil); err != nil {
		return nil, err
	}
	return &objs, nil
}

func possibleCPUs() int {
	n, err := ebpf.PossibleCPU()
	if err != nil {
		return -1
	}
	return n
}

// Slot indices, matching the SLOT_* defines in bpf/xdp_flowstat.c.
const (
	slotV4TCP = iota
	slotV4UDP
	slotV4ICMP
	slotV4Other
	slotV6TCP
	slotV6UDP
	slotV6ICMP
	slotV6Other
	slotNonIP
	slotMax
)

// readCounters reads every slot of the per-CPU array and sums each one across
// all CPUs.
//
// For a BPF_MAP_TYPE_PERCPU_ARRAY the kernel returns one value per possible
// CPU, so the destination must be a slice: cilium/ebpf sizes it from
// ebpf.MustPossibleCPU(). Summing here is why the kernel side needs no atomic
// -- each CPU writes only its own copy.
func readCounters(m *ebpf.Map) ([slotMax]uint64, error) {
	var totals [slotMax]uint64

	for slot := uint32(0); slot < slotMax; slot++ {
		var perCPU []uint64
		if err := m.Lookup(&slot, &perCPU); err != nil {
			return totals, fmt.Errorf("lookup slot %d: %w", slot, err)
		}
		for _, v := range perCPU {
			totals[slot] += v
		}
	}

	return totals, nil
}

// startMetricsServer registers the collector on its own registry and serves
// /metrics in the background.
//
// A private registry rather than prometheus.DefaultRegisterer: nothing is
// exported unless this function asks for it, so a dependency cannot silently
// add metrics to this binary's output.
func startMetricsServer(addr string, src mapSource, topn int, capacity uint32) *http.Server {
	reg := prometheus.NewRegistry()
	reg.MustRegister(
		newCollector(src),
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
	)

	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{
		ErrorHandling: promhttp.HTTPErrorOnError,
	}))
	mux.Handle("/topn", topnHandler(src, topn, capacity))

	srv := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	go func() {
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("metrics server: %v", err)
		}
	}()

	return srv
}
