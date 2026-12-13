//go:build freebsd

package route

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/zombocoder/go-freebsd-route/internal/abi"
	"github.com/zombocoder/go-freebsd-route/internal/netlink"
)

// osPathCount is how many entries netstat(1) lists for a destination.
func osPathCount(t *testing.T, fib uint32, dst string) int {
	t.Helper()
	n := 0
	for _, d := range osDestinations(t, fib) {
		if d == dst {
			n++
		}
	}
	return n
}

func run(t *testing.T, args ...string) {
	t.Helper()
	if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
		t.Fatalf("%v: %v %s", args, err, out)
	}
}

// TestNativeM2 runs in the same disposable jail as TestNativeLive.
func TestNativeM2(t *testing.T) {
	if os.Getenv("ROUTE_LIVE") != "1" {
		t.Skip("set ROUTE_LIVE=1, in a disposable VNET jail only")
	}
	ifn := os.Getenv("ROUTE_IF")
	c, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	caps, err := c.Available(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ev := map[string]any{"capabilities": caps}
	var checks []string
	ok := func(s string) { checks = append(checks, s) }
	gw2, gw3, gw4 := netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.3"), netip.MustParseAddr("192.0.2.4")
	one := uint32(1)

	// Events: start watching fib 1 before anything changes there.
	wctx, wcancel := context.WithCancel(ctx)
	ch, err := c.Watch(wctx, WatchOptions{Filter: Filter{FIB: &one}, Reconcile: 500 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	m := mirror{}
	m.apply(next(t, ch))
	expect := func(kind EventKind, dst string) Event {
		t.Helper()
		for {
			e := next(t, ch)
			m.apply(e)
			if e.Kind == kind && e.Key.Destination.String() == dst {
				return e
			}
			if e.Kind == EventError {
				t.Fatalf("watch error: %v", e.Err)
			}
		}
	}

	// RTE-06: multipath groups, written whole.
	if caps.Multipath {
		dst := netip.MustParsePrefix("10.90.0.0/16")
		g := Route{FIB: 1, Destination: dst, NextHops: []NextHop{{Gateway: gw2}, {Gateway: gw3, Weight: 3}}}
		got, err := c.Add(ctx, g)
		if err != nil || !got.Multipath || len(got.NextHops) != 2 {
			t.Fatalf("add group: %+v %v", got, err)
		}
		if n := osPathCount(t, 1, dst.String()); n != 2 {
			t.Errorf("netstat lists %d paths, want 2", n)
		}
		if e := expect(EventAdded, dst.String()); len(e.Route.NextHops) != 2 {
			t.Errorf("event for the group: %+v", e.Route)
		}
		weights := map[netip.Addr]uint32{}
		for _, nh := range got.NextHops {
			weights[nh.Gateway] = nh.Weight
		}
		if weights[gw2] != 1 || weights[gw3] != 3 {
			t.Errorf("weights %v", weights)
		}
		three := Route{FIB: 1, Destination: dst, NextHops: []NextHop{{Gateway: gw2}, {Gateway: gw3}, {Gateway: gw4}}}
		res, err := c.Ensure(ctx, three, EnsureOptions{})
		if err != nil || res.Action != ActionReplace || len(res.After.NextHops) != 3 {
			t.Fatalf("grow group: %+v %v", res, err)
		}
		if n := osPathCount(t, 1, dst.String()); n != 3 {
			t.Errorf("netstat lists %d paths, want 3", n)
		}
		// A path added by route(8) is seen; Ensure puts the group back.
		run(t, "route", "-q", "add", "-fib", "1", "-net", dst.String(), "192.0.2.5")
		cur, _ := c.Get(ctx, Key{FIB: 1, Destination: dst})
		if len(cur.NextHops) != 4 {
			t.Errorf("after route(8) append: %d paths", len(cur.NextHops))
		}
		if res, err := c.Ensure(ctx, three, EnsureOptions{}); err != nil || res.Action != ActionReplace || len(res.After.NextHops) != 3 {
			t.Errorf("ensure back to 3: %+v %v", res, err)
		}
		// Shrink to one path, grow again, delete the whole group.
		cur, _ = c.Get(ctx, Key{FIB: 1, Destination: dst})
		single, err := c.Change(ctx, cur, Route{FIB: 1, Destination: dst, NextHops: []NextHop{{Gateway: gw2}}}, WriteOptions{})
		if err != nil || single.Multipath || len(single.NextHops) != 1 {
			t.Fatalf("shrink: %+v %v", single, err)
		}
		grown, err := c.Change(ctx, single, g, WriteOptions{})
		if err != nil || len(grown.NextHops) != 2 {
			t.Fatalf("grow: %+v %v", grown, err)
		}
		if err := c.Delete(ctx, grown, WriteOptions{}); err != nil {
			t.Fatalf("delete group: %v", err)
		}
		if n := osPathCount(t, 1, dst.String()); n != 0 {
			t.Errorf("netstat still lists %d paths", n)
		}
		expect(EventRemoved, dst.String())
		ok("multipath: add with weights, grow, external append seen and undone, shrink, grow, delete whole; netstat agrees")
	}

	// RTE-07: events for changes over netlink and over the routing socket.
	_, err = c.Add(ctx, Route{FIB: 1, Destination: netip.MustParsePrefix("10.91.0.0/16"), NextHops: []NextHop{{Gateway: gw2}}})
	if err != nil {
		t.Fatal(err)
	}
	if e := expect(EventAdded, "10.91.0.0/16"); e.Reconciled || !e.Route.NextHops[0].Gateway.IsValid() {
		t.Errorf("added: %+v", e)
	}
	run(t, "route", "-q", "change", "-fib", "1", "-net", "10.91.0.0/16", "192.0.2.3")
	if e := expect(EventChanged, "10.91.0.0/16"); e.Route.NextHops[0].Gateway != gw3 {
		t.Errorf("changed by route(8): %+v", e.Route)
	}
	run(t, "route", "-q", "delete", "-fib", "1", "-net", "10.91.0.0/16")
	expect(EventRemoved, "10.91.0.0/16")
	ok("events for netlink and routing-socket changes")

	// A storm: 2000 changes against a 4 KiB socket buffer and a reader
	// that does not read. The kernel drops notifications silently; the
	// watch converges by reconciliation.
	sctx, scancel := context.WithCancel(ctx)
	sch, err := c.Watch(sctx, WatchOptions{Filter: Filter{FIB: &one}, Reconcile: 500 * time.Millisecond, Buffer: 8, SocketBuffer: 4096})
	if err != nil {
		t.Fatal(err)
	}
	sm := mirror{}
	sm.apply(next(t, sch))
	const storm = 2000
	for i := range storm {
		w := abi.Write{Dst: netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 130 + byte(i/256), byte(i), 0}), 24), Table: 1, Type: abi.RTNUnicast, Gateway: gw2}
		if err := c.b.newRoute(ctx, w, netlink.FlagCreate|netlink.FlagExcl); err != nil {
			t.Fatalf("storm %d: %v", i, err)
		}
	}
	start := time.Now()
	seen := converge(t, c, sch, sm, Filter{FIB: &one})
	reconciled, overflow := 0, 0
	for _, e := range seen {
		if e.Reconciled {
			reconciled++
		}
		if e.Kind == EventResync && e.Reason == "overflow" {
			overflow++
		}
	}
	if reconciled == 0 && overflow == 0 {
		t.Error("the storm lost nothing: the test did not exercise loss")
	}
	ev["storm"] = map[string]any{"changes": storm, "events": len(seen), "reconciled": reconciled, "overflow_resyncs": overflow, "converged_ms": time.Since(start).Milliseconds()}
	scancel()
	for range sch {
	}
	ok(fmt.Sprintf("storm of %d changes: converged (%d reconciled events, %d overflow resyncs)", storm, reconciled, overflow))
	for i := range storm {
		p := netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 130 + byte(i/256), byte(i), 0}), 24)
		if err := c.b.delRoute(ctx, p, 1, netip.Addr{}, 0); err != nil {
			t.Fatalf("storm cleanup: %v", err)
		}
	}
	for _, e := range converge(t, c, ch, m, Filter{FIB: &one}) {
		if e.Kind == EventError {
			t.Logf("watch error during the storm: %v", e.Err)
		}
	}

	// RTE-08/09: plan and apply over a managed inventory.
	for _, d := range []string{"10.121.0.0/16", "10.122.0.0/16", "10.123.0.0/16"} {
		run(t, "route", "-q", "add", "-fib", "1", "-net", d, "192.0.2.2")
	}
	desired := Desired{
		Routes: []Route{
			{FIB: 1, Destination: netip.MustParsePrefix("10.120.0.0/16"), NextHops: []NextHop{{Gateway: gw3}}},
			{FIB: 1, Destination: netip.MustParsePrefix("10.121.0.0/16"), NextHops: []NextHop{{Gateway: gw3}}},
		},
		Managed: []Key{{FIB: 1, Destination: netip.MustParsePrefix("10.122.0.0/16")}},
	}
	pl, err := c.Plan(ctx, desired, PlanOptions{})
	if err != nil || len(pl.Operations) != 3 {
		t.Fatalf("plan: %+v %v", pl, err)
	}
	res, err := c.Apply(ctx, pl)
	if err != nil || len(res.Applied) != 3 {
		t.Fatalf("apply: %+v %v", res, err)
	}
	if g, _ := osRouteGet(1, "10.120.0.0/16"); g.Gateway != "192.0.2.3" {
		t.Errorf("10.120: %+v", g)
	}
	if g, _ := osRouteGet(1, "10.121.0.0/16"); g.Gateway != "192.0.2.3" {
		t.Errorf("10.121: %+v", g)
	}
	if g, err := osRouteGet(1, "10.122.0.0/16"); err == nil && g.Destination == "10.122.0.0" {
		t.Errorf("10.122 not deleted: %+v", g)
	}
	if g, _ := osRouteGet(1, "10.123.0.0/16"); g.Gateway != "192.0.2.2" {
		t.Errorf("unmanaged 10.123 touched: %+v", g)
	}
	// Stale: route(8) changes a planned key between plan and apply.
	desired.Routes[0].NextHops[0].Gateway = gw4
	desired.Routes[1].NextHops[0].Gateway = gw4
	pl, err = c.Plan(ctx, desired, PlanOptions{})
	if err != nil || len(pl.Operations) != 2 {
		t.Fatalf("plan 2: %+v %v", pl, err)
	}
	run(t, "route", "-q", "change", "-fib", "1", "-net", "10.121.0.0/16", "192.0.2.5")
	res, err = c.Apply(ctx, pl)
	if !errors.Is(err, ErrConflict) || len(res.Applied) != 1 || res.Failed == nil || res.Failed.Key.Destination.String() != "10.121.0.0/16" {
		t.Fatalf("stale apply: %+v %v", res, err)
	}
	if g, _ := osRouteGet(1, "10.121.0.0/16"); g.Gateway != "192.0.2.5" {
		t.Errorf("the other writer's change was overwritten: %+v", g)
	}
	ok("plan/apply: add, replace, delete managed; unmanaged untouched; stale plan stopped with exact partial result")
	for _, d := range []string{"10.120.0.0/16", "10.121.0.0/16", "10.123.0.0/16"} {
		run(t, "route", "-q", "delete", "-fib", "1", "-net", d)
	}

	// RTE-05: concurrent writers in fib 0 and fib 1 keep to their tables
	// and never change the process's fib.
	fibBefore := sysctlInt(t, "net.my_fibnum")
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for _, fib := range []uint32{0, 1} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cc, err := New()
			if err != nil {
				errs <- err
				return
			}
			defer cc.Close()
			for i := range 100 {
				r := Route{FIB: fib, Destination: netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 140 + byte(fib), byte(i), 0}), 24), NextHops: []NextHop{{Gateway: gw2}}}
				got, err := cc.Add(ctx, r)
				if err == nil {
					err = cc.Delete(ctx, got, WriteOptions{})
				}
				if err != nil {
					errs <- fmt.Errorf("fib %d: %w", fib, err)
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if after := sysctlInt(t, "net.my_fibnum"); after != fibBefore {
		t.Errorf("process fib %d -> %d", fibBefore, after)
	}
	ok("concurrent writers in fib 0 and 1, process fib unchanged")

	// RTE-10: a renamed interface shows in events and later writes.
	run(t, "ifconfig", ifn, "name", "rt0")
	restored := false
	defer func() {
		if !restored {
			exec.Command("ifconfig", "rt0", "name", ifn).Run()
		}
	}()
	renamed := false
	var lastErr error
	deadline := time.After(10 * time.Second)
	for !renamed {
		select {
		case e, open := <-ch:
			if !open {
				t.Fatalf("the watch ended before the rename (last error: %v)", lastErr)
			}
			if e.Kind == EventError {
				lastErr = e.Err
			}
			m.apply(e)
			// Reported by the link notification ("interfaces") or by a
			// periodic reconciliation that came first.
			if e.Kind == EventChanged && e.Reconciled && e.Route.NextHops[0].Interface == "rt0" {
				renamed = true
			}
		case <-deadline:
			t.Fatal("no event for the rename")
		}
	}
	if _, err := c.Add(ctx, Route{FIB: 1, Destination: netip.MustParsePrefix("10.124.0.0/16"), NextHops: []NextHop{{Interface: ifn}}}); !errors.Is(err, ErrNotFound) {
		t.Errorf("old name accepted: %v", err)
	}
	run(t, "ifconfig", "rt0", "name", ifn)
	restored = true
	ok("interface rename reported, old name refused")

	// Cancel closes the channel.
	wcancel()
	for range ch {
	}
	ok("cancel closes the event channel")

	// Benchmark: dump 10k routes.
	const n = 10000
	for i := range n {
		w := abi.Write{Dst: netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 200 + byte(i/(256*64)), byte(i / 256 % 64), byte(i)}), 32), Table: 1, Type: abi.RTNUnicast, Gateway: gw2}
		if err := c.b.newRoute(ctx, w, netlink.FlagCreate|netlink.FlagExcl); err != nil {
			t.Fatalf("bench add %d: %v", i, err)
		}
	}
	var times []time.Duration
	var ms0, ms1 runtime.MemStats
	var ru0, ru1 syscall.Rusage
	runtime.ReadMemStats(&ms0)
	syscall.Getrusage(syscall.RUSAGE_SELF, &ru0)
	const runs = 20
	for range runs {
		s := time.Now()
		rs, err := c.List(ctx, Filter{FIB: &one, Family: FamilyIPv4})
		times = append(times, time.Since(s))
		if err != nil || len(rs) < n {
			t.Fatalf("list %d: %v", len(rs), err)
		}
	}
	syscall.Getrusage(syscall.RUSAGE_SELF, &ru1)
	runtime.ReadMemStats(&ms1)
	slices.Sort(times)
	p95 := times[runs*95/100-1]
	cpu := time.Duration((ru1.Utime.Nano() + ru1.Stime.Nano()) - (ru0.Utime.Nano() + ru0.Stime.Nano()))
	if p95 > 2*time.Second {
		t.Errorf("dump of %d routes: p95 %v > 2s", n, p95)
	}
	ev["bench"] = map[string]any{
		"routes": n, "runs": runs,
		"p50_us": times[runs/2].Microseconds(), "p95_us": p95.Microseconds(),
		"cpu_us_per_list":      cpu.Microseconds() / runs,
		"allocs_per_list":      (ms1.Mallocs - ms0.Mallocs) / runs,
		"alloc_bytes_per_list": (ms1.TotalAlloc - ms0.TotalAlloc) / runs,
	}
	ok(fmt.Sprintf("dump of %d routes: p50 %v, p95 %v", n, times[runs/2].Round(time.Microsecond), p95.Round(time.Microsecond)))
	for i := range n {
		p := netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 200 + byte(i/(256*64)), byte(i / 256 % 64), byte(i)}), 32)
		if err := c.b.delRoute(ctx, p, 1, netip.Addr{}, 0); err != nil {
			t.Fatalf("bench cleanup: %v", err)
		}
	}
	ev["checks"] = checks
	writeEvidence(t, "m2.json", ev)
}
