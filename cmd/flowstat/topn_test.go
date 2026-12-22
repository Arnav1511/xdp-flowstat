package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"testing"
)

// The Go key must be byte-identical to what the BPF program writes, or every
// lookup from userspace misses and every address decodes wrong.
func TestKeyEncoding(t *testing.T) {
	tests := []struct {
		addr string
		want srcKey
	}{
		{
			// BPF side: addr[2] = htonl(0x0000ffff); addr[3] = ip->saddr.
			addr: "10.200.0.2",
			want: srcKey{10: 0xff, 11: 0xff, 12: 10, 13: 200, 14: 0, 15: 2},
		},
		{
			addr: "0.0.0.0",
			want: srcKey{10: 0xff, 11: 0xff},
		},
		{
			// BPF side: the 16 saddr bytes copied verbatim.
			addr: "fd00::1",
			want: srcKey{0: 0xfd, 15: 1},
		},
		{
			addr: "2001:db8:aaaa:bbbb:cccc:dddd:eeee:ffff",
			want: srcKey{0x20, 0x01, 0x0d, 0xb8, 0xaa, 0xaa, 0xbb, 0xbb,
				0xcc, 0xcc, 0xdd, 0xdd, 0xee, 0xee, 0xff, 0xff},
		},
	}
	for _, tt := range tests {
		a := netip.MustParseAddr(tt.addr)
		if got := keyFromAddr(a); got != tt.want {
			t.Errorf("keyFromAddr(%s) = % x, want % x", tt.addr, got, tt.want)
		}
		// Round trip: IPv4 must come back as a 4-byte address, not
		// ::ffff:a.b.c.d, or JSON output shows mapped addresses.
		if got := tt.want.addr(); got != a {
			t.Errorf("srcKey(% x).addr() = %s, want %s", tt.want, got, a)
		}
	}
}

// The documented ambiguity: an IPv6 source written literally as
// ::ffff:a.b.c.d shares a key with that IPv4 address.
func TestKeyMappedIPv6CollidesWithIPv4(t *testing.T) {
	v4 := keyFromAddr(netip.MustParseAddr("192.0.2.1"))
	mapped := keyFromAddr(netip.MustParseAddr("::ffff:192.0.2.1"))
	if v4 != mapped {
		t.Fatalf("expected the documented collision; keys differ: % x vs % x", v4, mapped)
	}
}

func tk(addr string, pkts, bytes uint64) talker {
	return talker{Addr: netip.MustParseAddr(addr), Packets: pkts, Bytes: bytes}
}

func addrs(ts []talker) []string {
	out := make([]string, len(ts))
	for i, t := range ts {
		out[i] = t.Addr.String()
	}
	return out
}

func TestTopNOrdering(t *testing.T) {
	all := []talker{
		tk("10.0.0.1", 5, 500),
		tk("10.0.0.2", 50, 100),
		tk("fd00::1", 20, 9000),
		tk("10.0.0.3", 20, 2000),
		tk("10.0.0.4", 1, 64),
		tk("10.0.0.5", 20, 2000), // exact tie with .3: address decides
	}

	tests := []struct {
		name string
		n    int
		by   rankBy
		want []string
	}{
		{"by packets, full", 10, byPackets,
			// 20-packet tie broken by bytes (fd00::1 has most), then the
			// remaining exact tie by address ascending.
			[]string{"10.0.0.2", "fd00::1", "10.0.0.3", "10.0.0.5", "10.0.0.1", "10.0.0.4"}},
		{"by packets, truncated", 3, byPackets,
			[]string{"10.0.0.2", "fd00::1", "10.0.0.3"}},
		{"by bytes", 3, byBytes,
			[]string{"fd00::1", "10.0.0.3", "10.0.0.5"}},
		{"n of one", 1, byPackets, []string{"10.0.0.2"}},
		{"n zero", 0, byPackets, []string{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := addrs(topN(all, tt.n, tt.by))
			if !slices.Equal(got, tt.want) {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

// The result must not depend on the order the map happened to return
// entries in -- hash maps iterate in bucket order, which is arbitrary.
func TestTopNIndependentOfInputOrder(t *testing.T) {
	all := []talker{
		tk("10.0.0.1", 3, 1), tk("10.0.0.2", 3, 1), tk("10.0.0.3", 3, 1),
		tk("10.0.0.4", 9, 1), tk("::1", 3, 1),
	}
	want := addrs(topN(all, 3, byPackets))
	for i := range len(all) {
		rot := append(slices.Clone(all[i:]), all[:i]...)
		slices.Reverse(rot)
		if got := addrs(topN(rot, 3, byPackets)); !slices.Equal(got, want) {
			t.Errorf("rotation %d: got %v, want %v", i, got, want)
		}
	}
	// IPv4 addresses sort before IPv6 in netip order.
	if !slices.Equal(want, []string{"10.0.0.4", "10.0.0.1", "10.0.0.2"}) {
		t.Errorf("unexpected tie-break order %v", want)
	}
}

func TestTopNEmptyAndShort(t *testing.T) {
	if got := topN(nil, 10, byPackets); len(got) != 0 {
		t.Errorf("empty input: got %v", got)
	}
	got := topN([]talker{tk("10.0.0.1", 1, 1)}, 10, byPackets)
	if len(got) != 1 {
		t.Errorf("n larger than input: got %d entries, want 1", len(got))
	}
}

type fakeSources struct {
	all []talker
	ins uint64
	err error
}

func (f fakeSources) sources() ([]talker, error) { return f.all, f.err }
func (f fakeSources) inserts() (uint64, error)   { return f.ins, f.err }

func TestTopNHandler(t *testing.T) {
	src := fakeSources{ins: 42, all: []talker{
		tk("10.0.0.1", 5, 5000), tk("10.0.0.2", 9, 90), tk("fd00::1", 7, 700),
	}}
	h := topnHandler(src, 2, 4096)

	get := func(q string) (*httptest.ResponseRecorder, topnResponse) {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/topn"+q, nil))
		var body topnResponse
		if rec.Code == http.StatusOK {
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("decode %q: %v", q, err)
			}
		}
		return rec, body
	}

	_, body := get("")
	if got := addrs(body.Top); !slices.Equal(got, []string{"10.0.0.2", "fd00::1"}) {
		t.Errorf("default: got %v", got)
	}
	if body.MapEntries != 3 || body.MapCapacity != 4096 || body.InsertsTotal != 42 || body.By != "packets" {
		t.Errorf("default: metadata wrong: %+v", body)
	}

	if _, body = get("?n=1&by=bytes"); !slices.Equal(addrs(body.Top), []string{"10.0.0.1"}) {
		t.Errorf("by=bytes: got %v", addrs(body.Top))
	}

	for _, q := range []string{"?n=0", "?n=-1", "?n=x", "?by=flows"} {
		if rec, _ := get(q); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400", q, rec.Code)
		}
	}

	h = topnHandler(fakeSources{err: errors.New("boom")}, 2, 4096)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/topn", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Errorf("read error: status %d, want 500", rec.Code)
	}
}
