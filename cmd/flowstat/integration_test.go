//go:build integration

// Integration tests: load the real program, attach it to a veth pair whose
// peer lives in its own network namespace, send traffic from known source
// addresses, and assert what the maps hold.
//
// Needs root and a kernel with BTF. Never touches an existing interface: it
// creates fsit0/fsit1 and netns fs-itest, refuses to run if they exist, and
// refuses to attach to any interface carrying a default route.
//
//	go test -c -tags integration -o bin/itest ./cmd/flowstat
//	sudo ./bin/itest -test.v -test.run Integration
package main

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/cilium/ebpf/link"
)

const (
	itNS     = "fs-itest"
	itHost   = "fsit0" // XDP attaches here, in the host netns
	itPeer   = "fsit1" // traffic originates here, inside itNS
	itHostV4 = "10.201.0.1"
	itHostV6 = "fd00:201::1"

	// Frame sizes for a default ping (56 data bytes):
	// eth 14 + IPv4 20 + ICMP 8 + 56, and eth 14 + IPv6 40 + ICMPv6 8 + 56.
	pingFrameV4 = 98
	pingFrameV6 = 118
)

func run(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

func inNS(t *testing.T, args ...string) string {
	t.Helper()
	return run(t, append([]string{"ip", "netns", "exec", itNS}, args...)...)
}

// setupVeth builds the pair with the given extra source addresses on the
// peer. IPv6 addresses are added with nodad and static neighbour entries are
// installed on both sides, so the test addresses send no neighbour discovery
// traffic and their counts are exact. (Link-local MLD/RS traffic still flows,
// from fe80:: or ::, which is why assertions filter to the test addresses.)
func setupVeth(t *testing.T, peerAddrs []netip.Addr) *net.Interface {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root: run the compiled test binary under sudo")
	}
	if _, err := net.InterfaceByName(itHost); err == nil {
		t.Fatalf("%s already exists; refusing to touch it", itHost)
	}
	if out, _ := exec.Command("ip", "netns", "list").Output(); strings.Contains(string(out), itNS) {
		t.Fatalf("netns %s already exists; refusing to touch it", itNS)
	}

	t.Cleanup(func() {
		exec.Command("ip", "link", "del", itHost).Run()
		exec.Command("ip", "netns", "del", itNS).Run()
	})

	run(t, "ip", "netns", "add", itNS)
	run(t, "ip", "link", "add", itHost, "type", "veth", "peer", "name", itPeer)
	run(t, "ip", "link", "set", itPeer, "netns", itNS)

	run(t, "ip", "addr", "add", itHostV4+"/16", "dev", itHost)
	run(t, "ip", "addr", "add", itHostV6+"/64", "dev", itHost, "nodad")
	run(t, "ip", "link", "set", itHost, "up")

	inNS(t, "ip", "link", "set", "lo", "up")
	for _, a := range peerAddrs {
		if a.Is4() {
			inNS(t, "ip", "addr", "add", a.String()+"/16", "dev", itPeer)
		} else {
			inNS(t, "ip", "addr", "add", a.String()+"/64", "dev", itPeer, "nodad")
		}
	}
	inNS(t, "ip", "link", "set", itPeer, "up")

	host, err := net.InterfaceByName(itHost)
	if err != nil {
		t.Fatal(err)
	}
	peerMAC := strings.Fields(inNS(t, "cat", "/sys/class/net/"+itPeer+"/address"))[0]

	// Static neighbours: no ARP / NS-NA exchange, so the only IP packets the
	// test addresses send are the pings.
	inNS(t, "ip", "neigh", "replace", itHostV4, "lladdr", host.HardwareAddr.String(), "dev", itPeer, "nud", "permanent")
	inNS(t, "ip", "neigh", "replace", itHostV6, "lladdr", host.HardwareAddr.String(), "dev", itPeer, "nud", "permanent")
	for _, a := range peerAddrs {
		run(t, "ip", "neigh", "replace", a.String(), "lladdr", peerMAC, "dev", itHost, "nud", "permanent")
	}

	if defaultRouteIfaces()[itHost] {
		t.Fatalf("%s carries a default route; refusing to attach", itHost)
	}
	return host
}

func attach(t *testing.T, iface *net.Interface, mode link.XDPAttachFlags, srcMapSize uint32) *flowstatObjects {
	t.Helper()
	objs, err := loadObjects(srcMapSize)
	if err != nil {
		t.Fatalf("load: %+v", err)
	}
	t.Cleanup(func() { objs.Close() })

	l, err := link.AttachXDP(link.XDPOptions{Program: objs.XdpFlowstat, Interface: iface.Index, Flags: mode})
	if err != nil {
		t.Fatalf("attach to %s: %v", iface.Name, err)
	}
	t.Cleanup(func() { l.Close() })
	return objs
}

func ping(t *testing.T, from netip.Addr, to string, count int) {
	t.Helper()
	args := []string{"ping", "-q", "-c", fmt.Sprint(count), "-i", "0.01", "-W", "1", "-I", from.String(), to}
	if from.Is6() {
		args = append([]string{"ping", "-6"}, args[1:]...)
	}
	inNS(t, args...)
}

func TestIntegrationPerSourceCounts(t *testing.T) {
	type want struct {
		addr  netip.Addr
		pings int
		frame uint64
	}
	sources := []want{
		{netip.MustParseAddr("10.201.0.10"), 7, pingFrameV4},
		{netip.MustParseAddr("10.201.0.11"), 3, pingFrameV4},
		{netip.MustParseAddr("fd00:201::10"), 5, pingFrameV6},
		{netip.MustParseAddr("fd00:201::11"), 2, pingFrameV6},
	}
	var peerAddrs []netip.Addr
	for _, s := range sources {
		peerAddrs = append(peerAddrs, s.addr)
	}
	host := setupVeth(t, peerAddrs)

	for _, mode := range []struct {
		name  string
		flags link.XDPAttachFlags
	}{
		{"generic", link.XDPGenericMode},
		{"native", link.XDPDriverMode}, // veth implements ndo_bpf
	} {
		t.Run(mode.name, func(t *testing.T) {
			objs := attach(t, host, mode.flags, defaultSrcMapSize)

			for _, s := range sources {
				dst := itHostV4
				if s.addr.Is6() {
					dst = itHostV6
				}
				ping(t, s.addr, dst, s.pings)
			}

			all, err := readSources(objs.SrcCount)
			if err != nil {
				t.Fatal(err)
			}
			got := map[netip.Addr]talker{}
			for _, tk := range all {
				got[tk.Addr] = tk
			}
			for _, s := range sources {
				g := got[s.addr]
				if g.Packets != uint64(s.pings) || g.Bytes != uint64(s.pings)*s.frame {
					t.Errorf("%s: got %d pkts / %d bytes, want %d / %d",
						s.addr, g.Packets, g.Bytes, s.pings, uint64(s.pings)*s.frame)
				}
			}

			// Our four sources, in the order their counts imply. Other
			// sources (link-local MLD from the peer) may appear too, so
			// filter rather than compare the whole list.
			var order []string
			for _, tk := range topN(all, len(all), byPackets) {
				if slices.Contains(peerAddrs, tk.Addr) {
					order = append(order, tk.Addr.String())
				}
			}
			wantOrder := "10.201.0.10 fd00:201::10 10.201.0.11 fd00:201::11"
			if strings.Join(order, " ") != wantOrder {
				t.Errorf("top-N order %v, want %s", order, wantOrder)
			}

			ins, err := readInserts(objs.SrcInserts)
			if err != nil {
				t.Fatal(err)
			}
			if ins != uint64(len(all)) {
				t.Errorf("inserts %d, entries %d: with no eviction they must match", ins, len(all))
			}

			// The protocol counters must have seen the same pings.
			totals, err := readCounters(objs.ProtoCount)
			if err != nil {
				t.Fatal(err)
			}
			if totals[slotV4ICMP] != 10 {
				t.Errorf("ipv4/icmp = %d, want 10", totals[slotV4ICMP])
			}
			if totals[slotV6ICMP] < 7 { // + any MLD/ND from link-local
				t.Errorf("ipv6/icmp = %d, want >= 7", totals[slotV6ICMP])
			}
			t.Logf("%s mode: %d sources in map, inserts=%d", mode.name, len(all), ins)
		})
	}
}

// Fill a deliberately small map with many more sources than it holds, and
// record what LRU actually does. Asserts only what LRU guarantees -- the map
// never exceeds max_entries, every insert is counted, the newest sources
// survive -- and logs the rest, because how early eviction starts depends on
// the CPU count (see README).
func TestIntegrationLRUEviction(t *testing.T) {
	const (
		mapSize = 64
		sources = 256
	)
	var peerAddrs []netip.Addr
	for i := range sources {
		peerAddrs = append(peerAddrs, netip.AddrFrom4([4]byte{10, 201, 1 + byte(i/250), 1 + byte(i%250)}))
	}
	host := setupVeth(t, peerAddrs)
	objs := attach(t, host, link.XDPGenericMode, mapSize)

	for _, a := range peerAddrs {
		ping(t, a, itHostV4, 1)
	}

	all, err := readSources(objs.SrcCount)
	if err != nil {
		t.Fatal(err)
	}
	ins, err := readInserts(objs.SrcInserts)
	if err != nil {
		t.Fatal(err)
	}

	present := map[netip.Addr]bool{}
	for _, tk := range all {
		present[tk.Addr] = true
	}
	ours := 0
	for _, a := range peerAddrs {
		if present[a] {
			ours++
		}
	}

	if len(all) > mapSize {
		t.Errorf("map holds %d entries, max_entries is %d", len(all), mapSize)
	}
	if ins < sources {
		t.Errorf("inserts %d < %d distinct test sources", ins, sources)
	}
	if last := peerAddrs[len(peerAddrs)-1]; !present[last] {
		t.Errorf("most recent source %s was evicted; LRU should keep it", last)
	}
	t.Logf("LRU: max_entries=%d, sent %d distinct sources, map now holds %d (%d of ours), inserts=%d",
		mapSize, sources, len(all), ours, ins)
}
