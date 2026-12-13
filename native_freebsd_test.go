//go:build freebsd

package route

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestNativeReadOnly runs anywhere on FreeBSD: it only reads.
func TestNativeReadOnly(t *testing.T) {
	c, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	caps, err := c.Available(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !caps.Netlink || caps.FIBs == 0 || caps.Reason != "" {
		t.Fatalf("%+v", caps)
	}
	if n := sysctlInt(t, "kern.osreldate"); caps.OSRelDate != n {
		t.Errorf("osreldate %d, sysctl %d", caps.OSRelDate, n)
	}
	if n := sysctlInt(t, "net.fibs"); int(caps.FIBs) != n {
		t.Errorf("fibs %d, sysctl %d", caps.FIBs, n)
	}
	rs, err := c.List(ctx, Filter{})
	if err != nil {
		t.Fatal(err)
	}
	lo, err := c.Lookup(ctx, netip.MustParseAddr("127.0.0.1"), 0)
	if err != nil || lo.Destination.String() != "127.0.0.1/32" || lo.NextHops[0].Interface != "lo0" {
		t.Errorf("lookup 127.0.0.1: %+v %v", lo, err)
	}
	t.Logf("%d routes in %d tables", len(rs), caps.FIBs)
}

func sysctlInt(t *testing.T, name string) int {
	t.Helper()
	out, err := exec.Command("sysctl", "-n", name).Output()
	if err != nil {
		t.Fatalf("sysctl %s: %v", name, err)
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// routeGet is route(8)'s view of one route: "route -n get".
type routeGet struct {
	Destination, Mask, Gateway, Interface, Flags string
	FIB                                          int
	MTU                                          int
}

func osRouteGet(fib uint32, dst string) (routeGet, error) {
	args := []string{"-n", "get", "-fib", strconv.FormatUint(uint64(fib), 10)}
	if p, err := netip.ParsePrefix(dst); err == nil && p.Addr().Is6() {
		args = append(args, "-inet6")
	}
	out, err := exec.Command("route", append(args, dst)...).CombinedOutput()
	if err != nil {
		return routeGet{}, fmt.Errorf("route %v: %v: %s", args, err, out)
	}
	var g routeGet
	lines := strings.Split(string(out), "\n")
	for i, l := range lines {
		if strings.Contains(l, "recvpipe") && i+1 < len(lines) {
			hdr, vals := strings.Fields(l), strings.Fields(lines[i+1])
			for j, h := range hdr {
				if h == "mtu" && j < len(vals) {
					g.MTU, _ = strconv.Atoi(vals[j])
				}
			}
			continue
		}
		k, v, ok := strings.Cut(strings.TrimSpace(l), ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch k {
		case "destination":
			g.Destination = v
		case "mask":
			g.Mask = v
		case "gateway":
			g.Gateway = v
		case "interface":
			g.Interface = v
		case "flags":
			g.Flags = v
		case "fib":
			g.FIB, _ = strconv.Atoi(v)
		}
	}
	return g, nil
}

// osDestinations is netstat(1)'s view of one table: its destinations,
// normalized to prefixes with zones.
func osDestinations(t *testing.T, fib uint32) []string {
	t.Helper()
	out, err := exec.Command("netstat", "-rnW", "-F", strconv.FormatUint(uint64(fib), 10), "--libxo", "json").Output()
	if err != nil {
		t.Fatalf("netstat: %v", err)
	}
	var doc any
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatalf("netstat json: %v\n%s", err, out)
	}
	// Find the "rt-family" list wherever libxo puts it.
	var dsts []string
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, c := range x {
				if k != "rt-family" {
					walk(c)
					continue
				}
				fams, _ := c.([]any)
				for _, f := range fams {
					fm, _ := f.(map[string]any)
					fam, _ := fm["address-family"].(string)
					entries, _ := fm["rt-entry"].([]any)
					for _, e := range entries {
						em, _ := e.(map[string]any)
						if d, ok := em["destination"].(string); ok {
							dsts = append(dsts, normDest(d, strings.Contains(fam, "6")))
						}
					}
				}
			}
		case []any:
			for _, c := range x {
				walk(c)
			}
		}
	}
	walk(doc)
	if len(dsts) == 0 {
		t.Fatalf("no routes in netstat's JSON:\n%s", out)
	}
	slices.Sort(dsts)
	return dsts
}

// normDest turns netstat's "default", "127.0.0.1", "fe80::%lo0/64" into
// "prefix%zone".
func normDest(d string, v6 bool) string {
	if d == "default" {
		if v6 {
			return "::/0"
		}
		return "0.0.0.0/0"
	}
	addr, bits, hasBits := strings.Cut(d, "/")
	addr, zone, _ := strings.Cut(addr, "%")
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return d
	}
	n := a.BitLen()
	if hasBits {
		n, _ = strconv.Atoi(bits)
	}
	s := netip.PrefixFrom(a, n).Masked().String()
	if zone != "" {
		s += "%" + zone
	}
	return s
}

func ourDestinations(rs []Route) []string {
	var d []string
	for _, r := range rs {
		s := r.Destination.String()
		if r.DestinationZone != "" {
			s += "%" + r.DestinationZone
		}
		d = append(d, s)
	}
	slices.Sort(d)
	return d
}

// TestNativeLive changes routes; it runs only in the disposable VNET
// jail scripts/vnet-test.sh sets up (ROUTE_LIVE=1), with net.fibs=2,
// ROUTE_IF on 192.0.2.1/24 and 2001:db8::1/64, and peers .2 / ::2.
func TestNativeLive(t *testing.T) {
	if os.Getenv("ROUTE_LIVE") != "1" {
		t.Skip("set ROUTE_LIVE=1, in a disposable VNET jail only")
	}
	ifn := os.Getenv("ROUTE_IF")
	c, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ev := map[string]any{}
	checks := []string{}
	ok := func(name string) { checks = append(checks, name) }

	caps, err := c.Available(ctx)
	if err != nil || caps.FIBs < 2 {
		t.Fatalf("need net.fibs >= 2: %+v %v", caps, err)
	}
	ev["capabilities"] = caps

	// Dumps match netstat, per table.
	for fib := range caps.FIBs {
		rs, err := c.List(ctx, Filter{FIB: &fib})
		if err != nil {
			t.Fatal(err)
		}
		if got, want := ourDestinations(rs), osDestinations(t, fib); !slices.Equal(got, want) {
			t.Errorf("fib %d: List %v, netstat %v", fib, got, want)
		}
	}
	ok("list matches netstat in every fib")

	// The connected route: pinned, kernel origin, on ROUTE_IF.
	conn, err := c.Lookup(ctx, netip.MustParseAddr("192.0.2.77"), 0)
	if err != nil || conn.Destination.String() != "192.0.2.0/24" || conn.NextHops[0].Interface != ifn || conn.Flags&FlagPinned == 0 {
		t.Fatalf("lookup connected: %+v %v", conn, err)
	}
	if _, err := c.Lookup(ctx, netip.MustParseAddr("10.20.0.1"), 1); !errors.Is(err, ErrNotFound) {
		t.Errorf("fib 1 has no route to 10.20.0.1 yet: %v", err)
	}
	if err := c.Delete(ctx, conn, WriteOptions{AllowDefault: true}); !errors.Is(err, ErrConflict) {
		t.Errorf("deleting the connected route: %v", err)
	}
	ll, err := c.Get(ctx, Key{Destination: netip.MustParsePrefix("fe80::/64"), DestinationZone: ifn})
	if err != nil || ll.DestinationZone != ifn {
		t.Errorf("link-local prefix: %+v %v", ll, err)
	}
	ok("connected and link-local routes read, protected")

	// Add in fib 1 only.
	gw := netip.MustParseAddr("192.0.2.2")
	r := Route{FIB: 1, Destination: netip.MustParsePrefix("10.20.0.0/16"), NextHops: []NextHop{{Gateway: gw}}}
	got, err := c.Add(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	if got.Origin != OriginStatic || got.NextHops[0].Interface != ifn || got.Flags&(FlagStatic|FlagGateway) != FlagStatic|FlagGateway {
		t.Errorf("added: %+v", got)
	}
	g, err := osRouteGet(1, "10.20.0.0/16")
	if err != nil || g.Gateway != "192.0.2.2" || g.Interface != ifn || g.FIB != 1 || g.Mask != "255.255.0.0" {
		t.Errorf("route get: %+v %v", g, err)
	}
	if g, err := osRouteGet(0, "10.20.0.1"); err == nil && g.Destination == "10.20.0.0" {
		t.Errorf("the route leaked into fib 0: %+v", g)
	}
	if _, err := c.Add(ctx, r); !errors.Is(err, ErrConflict) {
		t.Errorf("second add: %v", err)
	}
	ok("add in fib 1, read back, route(8) agrees, fib 0 untouched, duplicate refused")

	// Change: gateway and MTU, in place.
	n := Route{FIB: 1, Destination: r.Destination, MTU: ptr(uint32(1400)), NextHops: []NextHop{{Gateway: netip.MustParseAddr("192.0.2.3")}}}
	stale := Route{FIB: 1, Destination: r.Destination, NextHops: []NextHop{{Gateway: netip.MustParseAddr("192.0.2.9")}}}
	if _, err := c.Change(ctx, stale, n, WriteOptions{}); !errors.Is(err, ErrConflict) {
		t.Errorf("change with a stale old route: %v", err)
	}
	got2, err := c.Change(ctx, got, n, WriteOptions{})
	if err != nil || got2.MTU == nil || *got2.MTU != 1400 {
		t.Fatalf("change: %+v %v", got2, err)
	}
	if g, _ := osRouteGet(1, "10.20.0.0/16"); g.Gateway != "192.0.2.3" || g.MTU != 1400 {
		t.Errorf("route get after change: %+v", g)
	}
	ok("change gateway and mtu in place; route(8) agrees; stale old refused")

	// Ensure: idempotent, replaces a route(8) installed.
	if res, err := c.Ensure(ctx, n, EnsureOptions{}); err != nil || res.Action != ActionNone {
		t.Errorf("ensure same: %+v %v", res, err)
	}
	if out, err := exec.Command("route", "-q", "add", "-fib", "1", "-net", "10.21.0.0/16", "192.0.2.2").CombinedOutput(); err != nil {
		t.Fatalf("route add: %v %s", err, out)
	}
	e := Route{FIB: 1, Destination: netip.MustParsePrefix("10.21.0.0/16"), NextHops: []NextHop{{Gateway: netip.MustParseAddr("192.0.2.4")}}}
	if res, err := c.Ensure(ctx, e, EnsureOptions{DryRun: true}); err != nil || res.Action != ActionReplace {
		t.Errorf("ensure dry run: %+v %v", res, err)
	}
	if g, _ := osRouteGet(1, "10.21.0.0/16"); g.Gateway != "192.0.2.2" {
		t.Errorf("dry run changed the route: %+v", g)
	}
	if res, err := c.Ensure(ctx, e, EnsureOptions{}); err != nil || res.Action != ActionReplace {
		t.Errorf("ensure replace: %+v %v", res, err)
	}
	if g, _ := osRouteGet(1, "10.21.0.0/16"); g.Gateway != "192.0.2.4" {
		t.Errorf("after ensure: %+v", g)
	}
	ok("ensure: none, dry run, replace of a route(8) route")

	// Default route in fib 1: refused without AllowDefault.
	def := Route{FIB: 1, Destination: netip.MustParsePrefix("0.0.0.0/0"), NextHops: []NextHop{{Gateway: gw}}}
	if _, err := c.Ensure(ctx, def, EnsureOptions{}); !errors.Is(err, ErrConflict) {
		t.Errorf("default without permission: %v", err)
	}
	dg, err := c.Ensure(ctx, def, EnsureOptions{AllowDefault: true})
	if err != nil || dg.After == nil {
		t.Fatalf("default: %+v %v", dg, err)
	}
	if err := c.Delete(ctx, *dg.After, WriteOptions{}); !errors.Is(err, ErrConflict) {
		t.Errorf("delete default without permission: %v", err)
	}
	if err := c.Delete(ctx, *dg.After, WriteOptions{AllowDefault: true}); err != nil {
		t.Errorf("delete default: %v", err)
	}
	ok("default route guarded")

	// Blackhole and reject.
	bh, err := c.Add(ctx, Route{FIB: 0, Destination: netip.MustParsePrefix("198.51.100.0/24"), Type: TypeBlackhole})
	if err != nil || bh.Type != TypeBlackhole || bh.Flags&FlagBlackhole == 0 {
		t.Errorf("blackhole: %+v %v", bh, err)
	}
	if g, _ := osRouteGet(0, "198.51.100.0/24"); !strings.Contains(g.Flags, "BLACKHOLE") {
		t.Errorf("route get blackhole: %+v", g)
	}
	rj, err := c.Add(ctx, Route{FIB: 0, Destination: netip.MustParsePrefix("2001:db8:dead::/48"), Type: TypeReject})
	if err != nil || rj.Type != TypeReject || rj.Flags&FlagReject == 0 {
		t.Errorf("reject: %+v %v", rj, err)
	}
	if g, _ := osRouteGet(0, "2001:db8:dead::/48"); !strings.Contains(g.Flags, "REJECT") {
		t.Errorf("route get reject: %+v", g)
	}
	ok("blackhole and reject")

	// IPv6 via a link-local gateway; IPv6 via a global one.
	lg := netip.MustParseAddr("fe80::2").WithZone(ifn)
	l6, err := c.Add(ctx, Route{FIB: 0, Destination: netip.MustParsePrefix("2001:db8:1::/48"), NextHops: []NextHop{{Gateway: lg}}})
	if err != nil || l6.NextHops[0].Gateway != lg || l6.NextHops[0].Interface != ifn {
		t.Errorf("link-local gateway: %+v %v", l6, err)
	}
	if g, _ := osRouteGet(0, "2001:db8:1::/48"); !strings.HasPrefix(g.Gateway, "fe80::2") || g.Interface != ifn {
		t.Errorf("route get link-local gateway: %+v", g)
	}
	// A gateway no interface reaches is refused by the kernel.
	if _, err := c.Add(ctx, Route{FIB: 0, Destination: netip.MustParsePrefix("2001:db8:3::/48"), NextHops: []NextHop{{Gateway: netip.MustParseAddr("2001:db8:ffff::2")}}}); !errors.Is(err, ErrNotFound) && !errors.Is(err, ErrInvalid) {
		t.Errorf("unreachable gateway: %v", err)
	}
	if _, err := c.Add(ctx, Route{FIB: 0, Destination: netip.MustParsePrefix("2001:db8:2::/48"), NextHops: []NextHop{{Gateway: netip.MustParseAddr("2001:db8::2")}}}); err != nil {
		t.Errorf("global v6 gateway: %v", err)
	}
	ok("ipv6 via link-local and global gateways")

	// IPv4 via IPv6.
	if caps.IPv4ViaIPv6 {
		v, err := c.Add(ctx, Route{FIB: 0, Destination: netip.MustParsePrefix("10.70.0.0/16"), NextHops: []NextHop{{Gateway: netip.MustParseAddr("2001:db8::2")}}})
		if err != nil || v.NextHops[0].Gateway != netip.MustParseAddr("2001:db8::2") {
			t.Errorf("ipv4 via ipv6: %+v %v", v, err)
		}
		if g, _ := osRouteGet(0, "10.70.0.0/16"); g.Gateway != "2001:db8::2" {
			t.Errorf("route get ipv4 via ipv6: %+v", g)
		}
		ok("ipv4 via ipv6 gateway")
	}

	// Direct route on an interface.
	d, err := c.Add(ctx, Route{FIB: 0, Destination: netip.MustParsePrefix("203.0.113.0/24"), NextHops: []NextHop{{Interface: ifn}}})
	if err != nil || d.NextHops[0].Gateway.IsValid() || d.NextHops[0].Interface != ifn {
		t.Errorf("direct: %+v %v", d, err)
	}
	if g, _ := osRouteGet(0, "203.0.113.0/24"); g.Interface != ifn || strings.Contains(g.Flags, "GATEWAY") {
		t.Errorf("route get direct: %+v", g)
	}
	ok("direct interface route")

	// Multipath groups made by route(8) are read whole, never changed.
	if caps.Multipath {
		for _, h := range []string{"192.0.2.2", "192.0.2.3"} {
			if out, err := exec.Command("route", "-q", "add", "-fib", "0", "-net", "10.80.0.0/16", h).CombinedOutput(); err != nil {
				t.Fatalf("route add multipath: %v %s", err, out)
			}
		}
		mp, err := c.Get(ctx, Key{Destination: netip.MustParsePrefix("10.80.0.0/16")})
		if err != nil || !mp.Multipath || len(mp.NextHops) != 2 {
			t.Errorf("multipath: %+v %v", mp, err)
		}
		if err := c.Delete(ctx, mp, WriteOptions{}); !errors.Is(err, ErrUnsupported) {
			t.Errorf("delete multipath: %v", err)
		}
		if _, err := c.Ensure(ctx, Route{Destination: mp.Destination, NextHops: []NextHop{{Gateway: gw}}}, EnsureOptions{}); !errors.Is(err, ErrUnsupported) {
			t.Errorf("ensure over multipath: %v", err)
		}
		ok("multipath read, writes refused")
	}

	// Delete: stale refused, then gone.
	if err := c.Delete(ctx, got, WriteOptions{}); !errors.Is(err, ErrConflict) {
		t.Errorf("stale delete: %v", err)
	}
	if err := c.Delete(ctx, got2, WriteOptions{}); err != nil {
		t.Errorf("delete: %v", err)
	}
	if _, err := osRouteGet(1, "10.20.0.0/16"); err == nil {
		if g, _ := osRouteGet(1, "10.20.0.0/16"); g.Destination == "10.20.0.0" {
			t.Errorf("still there: %+v", g)
		}
	}
	if err := c.Delete(ctx, got2, WriteOptions{}); !errors.Is(err, ErrNotFound) {
		t.Errorf("second delete: %v", err)
	}
	ok("delete, stale refused, absent reported")

	// Scale: 1000 routes in fib 1, then a dump, then removal.
	const many = 1000
	start := time.Now()
	for i := range many {
		p := netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 100 + byte(i/256), byte(i % 256), 0}), 24)
		if _, err := c.Add(ctx, Route{FIB: 1, Destination: p, NextHops: []NextHop{{Gateway: gw}}}); err != nil {
			t.Fatalf("add %d: %v", i, err)
		}
	}
	addTime := time.Since(start)
	start = time.Now()
	one := uint32(1)
	rs, err := c.List(ctx, Filter{FIB: &one, Family: FamilyIPv4})
	listTime := time.Since(start)
	if err != nil || len(rs) < many {
		t.Fatalf("list %d: %v", len(rs), err)
	}
	if got, want := ourDestinations(rs), osDestinations(t, 1); len(got) > len(want) {
		t.Errorf("list has more than netstat: %d > %d", len(got), len(want))
	}
	for _, r := range rs {
		if strings.HasPrefix(r.Destination.String(), "10.1") && r.Destination.Bits() == 24 {
			if err := c.Delete(ctx, r, WriteOptions{}); err != nil {
				t.Fatalf("delete %s: %v", r.Destination, err)
			}
		}
	}
	ev["scale"] = map[string]any{"routes": many, "add_ms": addTime.Milliseconds(), "list_ms": listTime.Milliseconds()}
	ok(fmt.Sprintf("%d routes added, listed (%v), deleted", many, listTime.Round(time.Millisecond)))

	ev["checks"] = checks
	writeEvidence(t, "live.json", ev)
}

// TestNativeUnprivileged runs as nobody in the jail: reads work, writes
// are refused with ErrPermission.
func TestNativeUnprivileged(t *testing.T) {
	if os.Getenv("ROUTE_UNPRIV") != "1" {
		t.Skip("set ROUTE_UNPRIV=1 and run as an unprivileged user")
	}
	if os.Geteuid() == 0 {
		t.Fatal("run as an unprivileged user")
	}
	c, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.List(ctx, Filter{}); err != nil {
		t.Errorf("list: %v", err)
	}
	_, err = c.Add(ctx, Route{Destination: netip.MustParsePrefix("10.99.0.0/16"), Type: TypeBlackhole})
	if !errors.Is(err, ErrPermission) {
		t.Errorf("add as nobody: %v", err)
	}
}
