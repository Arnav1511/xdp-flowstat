package main

import (
	"slices"
	"strings"
	"testing"
)

func TestParseIPv4DefaultRoutes(t *testing.T) {
	// Wired and Wi-Fi both up, different metrics, plus a non-default route.
	const table = `Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask		MTU	Window	IRTT
eno1	00000000	0101A8C0	0003	0	0	100	00000000	0	0	0
wlo1	00000000	0101A8C0	0003	0	0	600	00000000	0	0	0
wlo1	0001A8C0	00000000	0001	0	0	600	00FFFFFF	0	0	0
eno2	00000000	00000000	0200	0	0	0	00000000	0	0	0
`
	got := parseIPv4DefaultRoutes(strings.NewReader(table))
	want := []string{"eno1", "wlo1"} // eno2 is a reject route, not usable
	if !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestParseIPv6DefaultRoutes(t *testing.T) {
	// Captured shape from a real host: two unreachable ::/0 routes on lo
	// (flags 00200200: reject set, RTF_UP clear) and one real uplink.
	const table = `00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200       lo
fe800000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001     wlo1
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000001 00000000 00450003     wlo1
00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200       lo
`
	got := parseIPv6DefaultRoutes(strings.NewReader(table))
	want := []string{"wlo1"}
	if !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}
