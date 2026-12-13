package route

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"syscall"
	"testing"

	"github.com/zombocoder/go-freebsd-route/internal/abi"
)

var ctx = context.Background()

func ptr[T any](v T) *T { return &v }

func setup(t *testing.T) (*Client, *fakeKernel) {
	t.Helper()
	k := newFake()
	c := newWithBackend(k)
	t.Cleanup(func() { c.Close() })
	return c, k
}

func pfx(s string) netip.Prefix { return netip.MustParsePrefix(s) }
func adr(s string) netip.Addr   { return netip.MustParseAddr(s) }

func via(fib uint32, dst, gw string) Route {
	return Route{FIB: fib, Destination: pfx(dst), NextHops: []NextHop{{Gateway: adr(gw)}}}
}

func TestAvailable(t *testing.T) {
	c, k := setup(t)
	caps, err := c.Available(ctx)
	if err != nil || !caps.Netlink || caps.FIBs != 2 || len(caps.Families) != 2 || caps.Reason != "" {
		t.Fatalf("%+v %v", caps, err)
	}
	if b, _ := json.Marshal(caps); !strings.Contains(string(b), `"families":["inet","inet6"]`) {
		t.Errorf("json: %s", b)
	}
	k.p.osreldate = 1302000
	if _, err := c.List(ctx, Filter{}); !errors.Is(err, ErrUnsupported) {
		t.Errorf("13.2: %v", err)
	}
	if n, _ := c.FIBCount(ctx); n != 2 {
		t.Errorf("fibs %d", n)
	}
}

func TestList(t *testing.T) {
	c, _ := setup(t)
	all, err := c.List(ctx, Filter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 7 || all[0].Destination.String() != "0.0.0.0/0" {
		t.Fatalf("%d routes, first %v", len(all), all[0].Destination)
	}
	var zones []string
	for _, r := range all {
		if r.Destination.String() == "fe80::/64" {
			zones = append(zones, r.DestinationZone)
		}
		if r.Destination.String() == "::/0" && r.NextHops[0].Gateway.String() != "fe80::1%em0" {
			t.Errorf("link-local gateway without zone: %v", r.NextHops[0].Gateway)
		}
	}
	if strings.Join(zones, ",") != "em0,em1" {
		t.Errorf("link-local zones %v", zones)
	}
	v6, _ := c.List(ctx, Filter{Family: FamilyIPv6, FIB: ptr(uint32(0))})
	if len(v6) != 4 {
		t.Errorf("v6: %d", len(v6))
	}
	if r, _ := c.List(ctx, Filter{FIB: ptr(uint32(1))}); len(r) != 0 {
		t.Errorf("fib 1: %v", r)
	}
	if _, err := c.List(ctx, Filter{FIB: ptr(uint32(2))}); !errors.Is(err, ErrInvalid) {
		t.Errorf("fib 2: %v", err)
	}
}

func TestLookupAndGet(t *testing.T) {
	c, _ := setup(t)
	r, err := c.Lookup(ctx, adr("192.0.2.77"), 0)
	if err != nil || r.Destination.String() != "192.0.2.0/24" || r.Flags&FlagPinned == 0 || r.Origin != OriginKernel {
		t.Fatalf("%+v %v", r, err)
	}
	if r, _ = c.Lookup(ctx, adr("8.8.8.8"), 0); !r.IsDefault() {
		t.Errorf("default: %+v", r)
	}
	if _, err := c.Lookup(ctx, adr("8.8.8.8"), 1); !errors.Is(err, ErrNotFound) {
		t.Errorf("empty fib: %v", err)
	}
	if _, err := c.Lookup(ctx, adr("fe80::99"), 0); !errors.Is(err, ErrInvalid) {
		t.Errorf("link-local without zone: %v", err)
	}
	if r, err = c.Lookup(ctx, adr("fe80::99%em1"), 0); err != nil || r.DestinationZone != "em1" {
		t.Errorf("link-local: %+v %v", r, err)
	}
	// Get is exact.
	if _, err := c.Get(ctx, Key{Destination: pfx("192.0.2.0/25")}); !errors.Is(err, ErrNotFound) {
		t.Errorf("exact: %v", err)
	}
	if _, err := c.Get(ctx, Key{Destination: pfx("192.0.2.1/24")}); !errors.Is(err, ErrInvalid) {
		t.Errorf("host bits: %v", err)
	}
	if r, err := c.Get(ctx, Key{Destination: pfx("fe80::/64"), DestinationZone: "em1"}); err != nil || r.NextHops[0].Interface != "em1" {
		t.Errorf("zoned get: %+v %v", r, err)
	}
}

func TestAddChangeDelete(t *testing.T) {
	c, k := setup(t)
	r := via(1, "10.20.0.0/16", "192.0.2.1")
	got, err := c.Add(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	if got.Origin != OriginStatic || got.Flags&FlagStatic == 0 || got.NextHops[0].Interface != "em0" || got.FIB != 1 {
		t.Fatalf("%+v", got)
	}
	if _, err := c.Add(ctx, r); !errors.Is(err, ErrConflict) || !errors.Is(err, syscall.EEXIST) {
		t.Errorf("second add: %v", err)
	}
	// FIB 0 is untouched.
	if _, err := c.Get(ctx, Key{FIB: 0, Destination: pfx("10.20.0.0/16")}); !errors.Is(err, ErrNotFound) {
		t.Errorf("fib 0: %v", err)
	}

	n := via(1, "10.20.0.0/16", "192.0.2.9")
	n.MTU = ptr(uint32(1400))
	// A stale old route is refused.
	if _, err := c.Change(ctx, via(1, "10.20.0.0/16", "192.0.2.5"), n, WriteOptions{}); !errors.Is(err, ErrConflict) {
		t.Errorf("stale change: %v", err)
	}
	got2, err := c.Change(ctx, got, n, WriteOptions{})
	if err != nil || got2.NextHops[0].Gateway != adr("192.0.2.9") || got2.MTU == nil || *got2.MTU != 1400 {
		t.Fatalf("change: %+v %v", got2, err)
	}
	if err := c.Delete(ctx, got, WriteOptions{}); !errors.Is(err, ErrConflict) {
		t.Errorf("stale delete: %v", err)
	}
	if err := c.Delete(ctx, got2, WriteOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Get(ctx, r.Key()); !errors.Is(err, ErrNotFound) {
		t.Errorf("after delete: %v", err)
	}
	if err := c.Delete(ctx, got2, WriteOptions{}); !errors.Is(err, ErrNotFound) {
		t.Errorf("second delete: %v", err)
	}
	w := k.writes
	// Interface routes and default routes are protected.
	conn, _ := c.Get(ctx, Key{Destination: pfx("192.0.2.0/24")})
	if err := c.Delete(ctx, conn, WriteOptions{AllowDefault: true}); !errors.Is(err, ErrConflict) {
		t.Errorf("pinned delete: %v", err)
	}
	def, _ := c.Get(ctx, Key{Destination: pfx("0.0.0.0/0")})
	if err := c.Delete(ctx, def, WriteOptions{}); !errors.Is(err, ErrConflict) {
		t.Errorf("default delete: %v", err)
	}
	if _, err := c.Change(ctx, def, via(0, "0.0.0.0/0", "192.0.2.2"), WriteOptions{}); !errors.Is(err, ErrConflict) {
		t.Errorf("default change: %v", err)
	}
	if k.writes != w {
		t.Error("a refused change wrote")
	}
	if _, err := c.Change(ctx, def, via(0, "0.0.0.0/0", "192.0.2.2"), WriteOptions{AllowDefault: true}); err != nil {
		t.Errorf("allowed default change: %v", err)
	}
}

func TestValidation(t *testing.T) {
	c, k := setup(t)
	bad := map[string]Route{
		"no path":        {Destination: pfx("10.0.0.0/8")},
		"host bits":      via(0, "10.0.0.1/8", "192.0.2.1"),
		"fib":            via(5, "10.0.0.0/8", "192.0.2.1"),
		"v4 gw on v6":    via(0, "2001:db8:9::/48", "192.0.2.1"),
		"ll no zone":     via(0, "2001:db8:9::/48", "fe80::1"),
		"multicast gw":   via(0, "10.0.0.0/8", "224.0.0.1"),
		"zone on global": via(0, "2001:db8:9::/48", "2001:db8::1%em1"),
		"bad type":       {Destination: pfx("10.0.0.0/8"), Type: "nat"},
		"blackhole gw":   {Destination: pfx("10.0.0.0/8"), Type: TypeBlackhole, NextHops: []NextHop{{Gateway: adr("192.0.2.1")}}},
		"no interface":   {Destination: pfx("10.0.0.0/8"), NextHops: []NextHop{{Interface: "em9"}}},
		"mtu":            {Destination: pfx("10.0.0.0/8"), MTU: ptr(uint32(10)), NextHops: []NextHop{{Interface: "em0"}}},
		"zone mismatch":  {Destination: pfx("2001:db8:9::/48"), NextHops: []NextHop{{Gateway: adr("fe80::1%em0"), Interface: "em1"}}},
	}
	for name, r := range bad {
		if _, err := c.Add(ctx, r); !errors.Is(err, ErrInvalid) && !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: %v", name, err)
		}
	}
	group := func(hs ...NextHop) Route { return Route{Destination: pfx("10.0.0.0/8"), NextHops: hs} }
	for name, r := range map[string]Route{
		"group without gateway": group(NextHop{Gateway: adr("192.0.2.1")}, NextHop{Interface: "em0"}),
		"weight 300":            group(NextHop{Gateway: adr("192.0.2.1"), Weight: 300}, NextHop{Gateway: adr("192.0.2.2")}),
		"duplicate path":        group(NextHop{Gateway: adr("192.0.2.1")}, NextHop{Gateway: adr("192.0.2.1")}),
	} {
		if _, err := c.Add(ctx, r); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	mtu := group(NextHop{Gateway: adr("192.0.2.1")}, NextHop{Gateway: adr("192.0.2.2")})
	mtu.MTU = ptr(uint32(1400))
	if _, err := c.Add(ctx, mtu); !errors.Is(err, ErrUnsupported) {
		t.Errorf("group with mtu: %v", err)
	}
	k.p.multipath = false
	if _, err := c.Add(ctx, group(NextHop{Gateway: adr("192.0.2.1")}, NextHop{Gateway: adr("192.0.2.2")})); !errors.Is(err, ErrUnsupported) {
		t.Errorf("group without kernel multipath: %v", err)
	}
	k.p.multipath = true
	k.p.ipv4ViaIPv6 = false
	if _, err := c.Add(ctx, Route{Destination: pfx("10.9.0.0/16"), NextHops: []NextHop{{Gateway: adr("fe80::1%em0")}}}); !errors.Is(err, ErrUnsupported) {
		t.Errorf("4 via 6 off: %v", err)
	}
	if k.writes != 0 {
		t.Errorf("%d writes", k.writes)
	}
	// Valid special routes.
	if r, err := c.Add(ctx, Route{Destination: pfx("198.51.100.0/24"), Type: TypeBlackhole}); err != nil || r.Type != TypeBlackhole || r.NextHops[0].Interface != "lo0" {
		t.Errorf("blackhole: %+v %v", r, err)
	}
	req := Route{Destination: pfx("2001:db8:7::/48"), NextHops: []NextHop{{Gateway: adr("fe80::1"), Interface: "em1"}}}
	if r, err := c.Add(ctx, req); err != nil || r.NextHops[0].Gateway.String() != "fe80::1%em1" {
		t.Errorf("link-local gw by interface: %+v %v", r, err)
	}
	if req.NextHops[0].Gateway.Zone() != "" || req.NextHops[0].InterfaceIndex != 0 {
		t.Errorf("the caller's route was modified: %+v", req.NextHops[0])
	}
	if r, err := c.Add(ctx, Route{Destination: pfx("203.0.113.0/24"), NextHops: []NextHop{{Interface: "em0"}}}); err != nil || r.NextHops[0].Gateway.IsValid() {
		t.Errorf("direct: %+v %v", r, err)
	}
}

func TestEnsure(t *testing.T) {
	c, k := setup(t)
	r := via(0, "10.30.0.0/16", "192.0.2.1")
	res, err := c.Ensure(ctx, r, EnsureOptions{DryRun: true})
	if err != nil || res.Action != ActionAdd || k.writes != 0 {
		t.Fatalf("dry run: %+v %v", res, err)
	}
	if res, err = c.Ensure(ctx, r, EnsureOptions{}); err != nil || res.Action != ActionAdd || res.After == nil {
		t.Fatalf("add: %+v %v", res, err)
	}
	w := k.writes
	if res, err = c.Ensure(ctx, r, EnsureOptions{}); err != nil || res.Action != ActionNone || k.writes != w {
		t.Fatalf("idempotent: %+v %v", res, err)
	}
	r2 := via(0, "10.30.0.0/16", "192.0.2.2")
	if res, err = c.Ensure(ctx, r2, EnsureOptions{}); err != nil || res.Action != ActionReplace || len(res.Differences) != 1 || res.Before == nil {
		t.Fatalf("replace: %+v %v", res, err)
	}
	// Foreign and pinned routes.
	k.tables[0] = append(k.tables[0], route4("10.40.0.0/16", 0, "192.0.2.3", 2, 186, abiRTFUpGw))
	if _, err := c.Ensure(ctx, via(0, "10.40.0.0/16", "192.0.2.4"), EnsureOptions{}); !errors.Is(err, ErrConflict) {
		t.Errorf("foreign: %v", err)
	}
	if res, err := c.Ensure(ctx, via(0, "10.40.0.0/16", "192.0.2.4"), EnsureOptions{ReplaceForeign: true}); err != nil || res.Action != ActionReplace {
		t.Errorf("foreign allowed: %+v %v", res, err)
	}
	if _, err := c.Ensure(ctx, Route{Destination: pfx("192.0.2.0/24"), NextHops: []NextHop{{Interface: "em1"}}}, EnsureOptions{ReplaceForeign: true, AllowDefault: true}); !errors.Is(err, ErrConflict) {
		t.Errorf("pinned: %v", err)
	}
	// Default routes.
	if _, err := c.Ensure(ctx, via(1, "0.0.0.0/0", "192.0.2.1"), EnsureOptions{}); !errors.Is(err, ErrConflict) {
		t.Errorf("default add: %v", err)
	}
	if res, err := c.Ensure(ctx, via(1, "0.0.0.0/0", "192.0.2.1"), EnsureOptions{AllowDefault: true}); err != nil || res.Action != ActionAdd {
		t.Errorf("default allowed: %+v %v", res, err)
	}
	// An unspecified MTU is not compared; a set one is.
	if res, _ := c.Ensure(ctx, r2, EnsureOptions{}); res.Action != ActionNone {
		t.Errorf("no mtu: %+v", res)
	}
	r3 := r2
	r3.MTU = ptr(uint32(1300))
	if res, _ := c.Ensure(ctx, r3, EnsureOptions{DryRun: true}); res.Action != ActionReplace {
		t.Errorf("mtu: %+v", res)
	}
}

const abiRTFUpGw = abi.RTFUp | abi.RTFGateway

func TestLostReply(t *testing.T) {
	c, k := setup(t)
	k.lostReply = true
	// The change happened: the read-back settles it.
	if _, err := c.Add(ctx, via(0, "10.50.0.0/16", "192.0.2.1")); err != nil {
		t.Fatalf("settled add: %v", err)
	}
	// A change that did not happen and got no reply is indeterminate.
	k.lostReply = false
	k.writeErr = errors.New("netlink: send: broken pipe")
	if _, err := c.Add(ctx, via(0, "10.60.0.0/16", "192.0.2.1")); !errors.Is(err, ErrIndeterminate) {
		t.Errorf("lost: %v", err)
	}
	// A kernel error is just an error.
	k.writeErr = kerr(syscall.ENETUNREACH)
	if _, err := c.Add(ctx, via(0, "10.60.0.0/16", "192.0.2.1")); errors.Is(err, ErrIndeterminate) || !errors.Is(err, syscall.ENETUNREACH) {
		t.Errorf("kernel error: %v", err)
	}
	k.writeErr = nil
	k.lostReply = true
	got, _ := c.Get(ctx, Key{Destination: pfx("10.50.0.0/16")})
	if err := c.Delete(ctx, got, WriteOptions{}); err != nil {
		t.Errorf("settled delete: %v", err)
	}
}

func TestClosed(t *testing.T) {
	c, _ := setup(t)
	c.Close()
	if _, err := c.List(ctx, Filter{}); !errors.Is(err, ErrClosed) {
		t.Error(err)
	}
	if c.Close() != nil {
		t.Error("second close")
	}
}

func TestMultipath(t *testing.T) {
	c, k := setup(t)
	// A group made by someone else (route(8)) is read whole.
	mp := route4("10.80.0.0/16", 0, "192.0.2.2", 2, abi.RTProtStatic, abiRTFUpGw|abi.RTFStatic)
	second := mp.NextHops[0]
	second.Gateway = adr("192.0.2.3")
	mp.NextHops = append(mp.NextHops, second)
	mp.Multipath = true
	k.tables[0] = append(k.tables[0], mp)
	r, err := c.Get(ctx, Key{Destination: pfx("10.80.0.0/16")})
	if err != nil || !r.Multipath || len(r.NextHops) != 2 {
		t.Fatalf("get: %+v %v", r, err)
	}
	// Ensure over it: same group in another order is unchanged.
	same := Route{Destination: r.Destination, NextHops: []NextHop{{Gateway: adr("192.0.2.3")}, {Gateway: adr("192.0.2.2")}}}
	if res, err := c.Ensure(ctx, same, EnsureOptions{}); err != nil || res.Action != ActionNone {
		t.Errorf("same group: %+v %v", res, err)
	}
	// New weights: replaced whole.
	weighted := Route{Destination: r.Destination, NextHops: []NextHop{{Gateway: adr("192.0.2.2"), Weight: 3}, {Gateway: adr("192.0.2.3")}}}
	res, err := c.Ensure(ctx, weighted, EnsureOptions{})
	if err != nil || res.Action != ActionReplace || len(res.After.NextHops) != 2 {
		t.Fatalf("weights: %+v %v", res, err)
	}
	if res, _ := c.Ensure(ctx, weighted, EnsureOptions{}); res.Action != ActionNone {
		t.Errorf("weights again: %+v", res)
	}
	// Add a new group, shrink it to one path, delete it.
	g := Route{FIB: 1, Destination: pfx("10.81.0.0/16"), NextHops: []NextHop{{Gateway: adr("192.0.2.2")}, {Gateway: adr("192.0.2.4"), Interface: "em0"}}}
	got, err := c.Add(ctx, g)
	if err != nil || !got.Multipath || len(got.NextHops) != 2 {
		t.Fatalf("add group: %+v %v", got, err)
	}
	one, err := c.Change(ctx, got, via(1, "10.81.0.0/16", "192.0.2.4"), WriteOptions{})
	if err != nil || one.Multipath || len(one.NextHops) != 1 {
		t.Fatalf("shrink: %+v %v", one, err)
	}
	if err := c.Delete(ctx, *res.After, WriteOptions{}); err != nil {
		t.Errorf("delete group: %v", err)
	}
	if _, err := c.Get(ctx, Key{Destination: pfx("10.80.0.0/16")}); !errors.Is(err, ErrNotFound) {
		t.Errorf("group after delete: %v", err)
	}
	// Without multipath in the kernel, gets are trusted as they are.
	k.tables[0] = append(k.tables[0], mp)
	k.p.multipath = false
	if r, _ := c.Get(ctx, Key{Destination: pfx("10.80.0.0/16")}); len(r.NextHops) != 1 {
		t.Errorf("no multipath: %+v", r)
	}
}

func TestJSONRoundTrip(t *testing.T) {
	c, _ := setup(t)
	rs, _ := c.List(ctx, Filter{})
	b, err := json.Marshal(rs)
	if err != nil {
		t.Fatal(err)
	}
	var back []Route
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(rs, back) {
		t.Errorf("round trip:\n%+v\n%+v", rs, back)
	}
	var f Flags
	if err := f.UnmarshalText([]byte("UGS+0x40000000")); err != nil || f != FlagUp|FlagGateway|FlagStatic|0x40000000 {
		t.Errorf("flags %v %v", f, err)
	}
	var o Origin
	if err := o.UnmarshalText([]byte("proto186")); err != nil || o != 186 {
		t.Errorf("origin %v %v", o, err)
	}
}
