package main

import (
	"bufio"
	"io"
	"os"
	"strconv"
	"strings"
)

// Route flags from include/uapi/linux/route.h. /proc prints them in hex.
const (
	rtfUp     = 0x0001 // route is usable
	rtfReject = 0x0200 // "unreachable" route: matches, then rejects
)

// defaultRouteIfaces returns every interface that carries a usable default
// route, IPv4 or IPv6.
//
// "Every" matters: a laptop with both wired and Wi-Fi up has a default route
// on each, at different metrics. Guarding only the first one /proc happens to
// list would leave the other -- possibly the one carrying your SSH session --
// unprotected. Likewise an IPv6-only uplink never appears in /proc/net/route.
func defaultRouteIfaces() map[string]bool {
	out := map[string]bool{}
	if f, err := os.Open("/proc/net/route"); err == nil {
		for _, i := range parseIPv4DefaultRoutes(f) {
			out[i] = true
		}
		f.Close()
	}
	if f, err := os.Open("/proc/net/ipv6_route"); err == nil {
		for _, i := range parseIPv6DefaultRoutes(f) {
			out[i] = true
		}
		f.Close()
	}
	return out
}

// usable reports whether a /proc route-flags field describes a route that
// actually forwards traffic: up, and not a reject (unreachable) route.
func usable(hexFlags string) bool {
	f, err := strconv.ParseUint(hexFlags, 16, 32)
	if err != nil {
		return false
	}
	return f&rtfUp != 0 && f&rtfReject == 0
}

// parseIPv4DefaultRoutes reads /proc/net/route format:
//
//	Iface Destination Gateway Flags RefCnt Use Metric Mask ...
//
// Destination and Mask are hex; a default route is 0.0.0.0/0.
func parseIPv4DefaultRoutes(r io.Reader) []string {
	var out []string
	s := bufio.NewScanner(r)
	s.Scan() // header row
	for s.Scan() {
		f := strings.Fields(s.Text())
		if len(f) < 8 {
			continue
		}
		if f[1] == "00000000" && f[7] == "00000000" && usable(f[3]) {
			out = append(out, f[0])
		}
	}
	return out
}

// parseIPv6DefaultRoutes reads /proc/net/ipv6_route format (no header):
//
//	dest destPrefixLen src srcPrefixLen nexthop metric refcnt use flags iface
//
// A default route is ::/0. The kernel installs unreachable ::/0 routes on lo
// with the reject flag set and RTF_UP clear; those are filtered by usable().
func parseIPv6DefaultRoutes(r io.Reader) []string {
	var out []string
	s := bufio.NewScanner(r)
	for s.Scan() {
		f := strings.Fields(s.Text())
		if len(f) < 10 {
			continue
		}
		if f[0] == strings.Repeat("0", 32) && f[1] == "00" && usable(f[8]) {
			out = append(out, f[9])
		}
	}
	return out
}
