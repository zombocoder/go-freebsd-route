package route

import (
	"context"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/zombocoder/go-freebsd-route/internal/abi"
)

// mirror is what a reader keeps by applying events.
type mirror map[Key]Route

func (m mirror) apply(ev Event) {
	switch ev.Kind {
	case EventResync:
		clear(m)
		for _, r := range ev.Snapshot {
			m[r.Key()] = r
		}
	case EventAdded, EventChanged:
		m[ev.Key] = *ev.Route
	case EventRemoved:
		delete(m, ev.Key)
	}
}

func next(t *testing.T, ch <-chan Event) Event {
	t.Helper()
	select {
	case ev, ok := <-ch:
		if !ok {
			t.Fatal("channel closed")
		}
		return ev
	case <-time.After(5 * time.Second):
		t.Fatal("no event")
	}
	return Event{}
}

// converge reads events until the mirror matches List.
func converge(t *testing.T, c *Client, ch <-chan Event, m mirror, f Filter) []Event {
	t.Helper()
	var seen []Event
	deadline := time.After(10 * time.Second)
	for {
		want, err := c.List(ctx, f)
		if err != nil {
			t.Fatal(err)
		}
		got := make([]Route, 0, len(m))
		for _, r := range m {
			got = append(got, r)
		}
		sortRoutes(got)
		if reflect.DeepEqual(got, want) {
			return seen
		}
		select {
		case ev, ok := <-ch:
			if !ok {
				t.Fatal("channel closed")
			}
			m.apply(ev)
			seen = append(seen, ev)
		case <-deadline:
			t.Fatalf("no convergence: mirror %d routes, table %d", len(got), len(want))
		}
	}
}

func watch(t *testing.T, c *Client, o WatchOptions) (<-chan Event, mirror, context.CancelFunc) {
	t.Helper()
	wctx, cancel := context.WithCancel(ctx)
	t.Cleanup(cancel)
	ch, err := c.Watch(wctx, o)
	if err != nil {
		t.Fatal(err)
	}
	ev := next(t, ch)
	if ev.Kind != EventResync || ev.Reason != "start" {
		t.Fatalf("first event %+v", ev)
	}
	m := mirror{}
	m.apply(ev)
	return ch, m, cancel
}

func TestWatchEvents(t *testing.T) {
	c, k := setup(t)
	zero := uint32(0)
	ch, m, cancel := watch(t, c, WatchOptions{Filter: Filter{FIB: &zero}})
	if len(m) != 7 {
		t.Fatalf("snapshot %d routes", len(m))
	}
	// A change in an unwatched table is not reported.
	if _, err := c.Add(ctx, via(1, "10.1.0.0/16", "192.0.2.2")); err != nil {
		t.Fatal(err)
	}
	r, err := c.Add(ctx, via(0, "10.2.0.0/16", "192.0.2.2"))
	if err != nil {
		t.Fatal(err)
	}
	ev := next(t, ch)
	if ev.Kind != EventAdded || ev.Key != r.Key() || ev.Reconciled || !reflect.DeepEqual(*ev.Route, r) {
		t.Fatalf("added: %+v", ev)
	}
	r2, _ := c.Change(ctx, r, via(0, "10.2.0.0/16", "192.0.2.3"), WriteOptions{})
	if ev = next(t, ch); ev.Kind != EventChanged || ev.Before.NextHops[0].Gateway != adr("192.0.2.2") || ev.Route.NextHops[0].Gateway != adr("192.0.2.3") {
		t.Fatalf("changed: %+v", ev)
	}
	c.Delete(ctx, r2, WriteOptions{})
	if ev = next(t, ch); ev.Kind != EventRemoved || ev.Route != nil || ev.Before == nil {
		t.Fatalf("removed: %+v", ev)
	}
	// A multipath notification names one path; the event has the group.
	g, err := c.Add(ctx, Route{Destination: pfx("10.3.0.0/16"), NextHops: []NextHop{{Gateway: adr("192.0.2.2")}, {Gateway: adr("192.0.2.3")}}})
	if err != nil {
		t.Fatal(err)
	}
	if ev = next(t, ch); ev.Kind != EventAdded || len(ev.Route.NextHops) != 2 || !reflect.DeepEqual(*ev.Route, g) {
		t.Fatalf("group: %+v", ev)
	}
	cancel()
	for range ch {
	}
	if n := k.openListeners(); n != 0 {
		t.Errorf("%d listeners open after cancel", n)
	}
}

func TestWatchReconcile(t *testing.T) {
	c, k := setup(t)
	ch, m, _ := watch(t, c, WatchOptions{Reconcile: 20 * time.Millisecond})
	// A change the kernel did not announce (its notification was lost).
	k.mu.Lock()
	k.tables[1] = append(k.tables[1], route4("10.9.0.0/16", 1, "192.0.2.2", 2, abi.RTProtStatic, abiRTFUpGw|abi.RTFStatic))
	k.mu.Unlock()
	ev := next(t, ch)
	if ev.Kind != EventAdded || !ev.Reconciled || ev.Reason != "periodic" || ev.Key.FIB != 1 {
		t.Fatalf("reconciled: %+v", ev)
	}
	m.apply(ev)
	converge(t, c, ch, m, Filter{})
}

func TestWatchKernelDrops(t *testing.T) {
	c, k := setup(t)
	k.subCap = 4
	ch, m, _ := watch(t, c, WatchOptions{Reconcile: 50 * time.Millisecond})
	for i := range 100 {
		p := netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 50, byte(i), 0}), 24)
		if _, err := c.Add(ctx, Route{FIB: 1, Destination: p, NextHops: []NextHop{{Gateway: adr("192.0.2.2")}}}); err != nil {
			t.Fatal(err)
		}
	}
	converge(t, c, ch, m, Filter{})
	if k.dropped == 0 {
		t.Log("no notification was dropped; the test did not exercise loss")
	}
}

func TestWatchOverflow(t *testing.T) {
	c, k := setup(t)
	k.subCap = 1000
	ch, m, _ := watch(t, c, WatchOptions{Buffer: 4})
	// The reader does not read while 50 changes happen.
	for i := range 50 {
		p := netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 60, byte(i), 0}), 24)
		if _, err := c.Add(ctx, Route{FIB: 1, Destination: p, NextHops: []NextHop{{Gateway: adr("192.0.2.2")}}}); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(100 * time.Millisecond)
	seen := converge(t, c, ch, m, Filter{})
	resync := false
	for _, ev := range seen {
		if ev.Kind == EventResync && ev.Reason == "overflow" {
			resync = true
		}
	}
	if !resync {
		t.Error("no overflow resync")
	}
}

func TestWatchBurstAndInterfaces(t *testing.T) {
	c, k := setup(t)
	// Drive one watcher's handling directly, with whole batches.
	w, err := c.newWatcher(ctx, WatchOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer w.src.close()
	m := mirror{}
	m.apply(<-w.out)
	drain := func() []Event {
		var out []Event
		for {
			select {
			case ev := <-w.out:
				m.apply(ev)
				out = append(out, ev)
			default:
				return out
			}
		}
	}
	// A large batch is settled with one dump of the tables it touches;
	// a change there that was not announced shows as such.
	var batch []notification
	k.mu.Lock()
	k.tables[1] = append(k.tables[1], route4("10.72.0.0/16", 1, "192.0.2.2", 2, abi.RTProtStatic, abiRTFUpGw|abi.RTFStatic))
	for i := range 300 {
		r := route4(netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 70, byte(i / 256), byte(i)}), 32).String(), 1, "192.0.2.2", 2, abi.RTProtStatic, abiRTFUpGw|abi.RTFStatic)
		k.tables[1] = append(k.tables[1], r)
		batch = append(batch, notification{route: r})
	}
	k.mu.Unlock()
	if !w.handle(ctx, batch) {
		t.Fatal("handle ended the watch")
	}
	seen := drain()
	unannounced := 0
	for _, ev := range seen {
		if ev.Reconciled {
			unannounced++
			if ev.Reason != "unannounced" || ev.Key.Destination.String() != "10.72.0.0/16" {
				t.Errorf("unexpected reconciled event %+v", ev)
			}
		}
	}
	if len(seen) != 301 || unannounced != 1 {
		t.Errorf("batch: %d events, %d unannounced", len(seen), unannounced)
	}
	// A small batch is settled key by key.
	k.mu.Lock()
	k.tables[1] = k.tables[1][:len(k.tables[1])-1]
	gone := batch[len(batch)-1].route
	k.mu.Unlock()
	w.handle(ctx, []notification{{route: gone, del: true}})
	if seen = drain(); len(seen) != 1 || seen[0].Kind != EventRemoved || seen[0].Reconciled {
		t.Errorf("single: %+v", seen)
	}
	// A rename: routes via em0 now name wan0.
	k.mu.Lock()
	k.ifs[1].Name = "wan0"
	k.mu.Unlock()
	w.handle(ctx, []notification{{link: true}})
	seen = drain()
	// The default route changes; the link-local prefix's key names its
	// interface, so it moves from fe80::/64%em0 to fe80::/64%wan0.
	kinds := map[string]EventKind{}
	for _, ev := range seen {
		if ev.Reason != "interfaces" {
			t.Errorf("reason %q", ev.Reason)
		}
		kinds[ev.Key.String()] = ev.Kind
		if ev.Route != nil {
			for _, nh := range ev.Route.NextHops {
				if nh.Interface == "em0" {
					t.Errorf("still em0: %+v", ev.Route)
				}
			}
		}
	}
	if kinds["fib 0 0.0.0.0/0"] != EventChanged || kinds["fib 0 fe80::/64%em0"] != EventRemoved || kinds["fib 0 fe80::/64%wan0"] != EventAdded {
		t.Errorf("rename: %v", kinds)
	}
	// A malformed notification: reconcile.
	k.mu.Lock()
	k.tables[1] = append(k.tables[1], route4("10.71.0.0/16", 1, "192.0.2.2", 2, abi.RTProtStatic, abiRTFUpGw|abi.RTFStatic))
	k.mu.Unlock()
	w.handle(ctx, []notification{{malformed: true}})
	if seen = drain(); len(seen) != 1 || seen[0].Reason != "malformed" || seen[0].Kind != EventAdded {
		t.Errorf("malformed: %+v", seen)
	}
}

func TestWatchInvalid(t *testing.T) {
	c, _ := setup(t)
	five := uint32(5)
	if _, err := c.Watch(ctx, WatchOptions{Filter: Filter{FIB: &five}}); err == nil {
		t.Error("fib 5 accepted")
	}
	if _, err := c.Watch(ctx, WatchOptions{Reconcile: -1}); err == nil {
		t.Error("negative interval accepted")
	}
}
