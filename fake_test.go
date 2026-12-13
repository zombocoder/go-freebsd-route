package route

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"syscall"

	"github.com/zombocoder/go-freebsd-route/internal/abi"
	"github.com/zombocoder/go-freebsd-route/internal/netlink"
)

// fakeKernel keeps routing tables with rtnetlink's semantics
// (add_route_flags, rib_del_route_px, handle_rtm_getroute).
type fakeKernel struct {
	mu     sync.Mutex
	p      probe
	ifs    []iface
	tables map[uint32][]abi.Route // by FIB
	writes int

	// Fault injection.
	lostReply bool  // apply a write, then fail as if the reply was lost
	writeErr  error // fail a write before applying it

	subs    []*fakeSub
	subCap  int // notification buffer per listener (default 64)
	dropped int // notifications lost to full buffers
}

func kerr(e syscall.Errno) error { return &netlink.Error{Errno: e} }

func newFake() *fakeKernel {
	k := &fakeKernel{
		p: probe{netlink: true, fibs: 2, multipath: true, ipv4ViaIPv6: true, inet6: true, osreldate: 1501000},
		ifs: []iface{
			{Index: 1, Name: "lo0", Flags: net.FlagUp | net.FlagLoopback},
			{Index: 2, Name: "em0", Flags: net.FlagUp, Addrs: []netip.Prefix{netip.MustParsePrefix("192.0.2.10/24"), netip.MustParsePrefix("fe80::10/64")}},
			{Index: 3, Name: "em1", Flags: net.FlagUp, Addrs: []netip.Prefix{netip.MustParsePrefix("2001:db8::10/64"), netip.MustParsePrefix("fe80::11/64")}},
		},
		tables: map[uint32][]abi.Route{},
	}
	pinned := uint32(abi.RTFUp | abi.RTFPinned)
	k.tables[0] = []abi.Route{
		route4("0.0.0.0/0", 0, "192.0.2.1", 2, abi.RTProtStatic, abi.RTFUp|abi.RTFGateway|abi.RTFStatic),
		route4("192.0.2.0/24", 0, "", 2, abi.RTProtKernel, pinned),
		route4("127.0.0.1/32", 0, "", 1, abi.RTProtKernel, abi.RTFUp|abi.RTFHost),
		route4("::/0", 0, "fe80::1", 2, abi.RTProtStatic, abi.RTFUp|abi.RTFGateway|abi.RTFStatic),
		route4("fe80::/64", 0, "", 2, abi.RTProtKernel, pinned),
		route4("fe80::/64", 0, "", 3, abi.RTProtKernel, pinned),
		route4("2001:db8::/64", 0, "", 3, abi.RTProtKernel, pinned),
	}
	return k
}

func route4(dst string, fib uint32, gw string, oif uint32, proto uint8, flags uint32) abi.Route {
	p := netip.MustParsePrefix(dst)
	fam := uint8(abi.AFInet)
	if p.Addr().Is6() {
		fam = abi.AFInet6
	}
	nh := abi.NextHop{IfIndex: oif, Weight: abi.DefaultWeight, RTFlags: flags}
	if gw != "" {
		nh.Gateway = netip.MustParseAddr(gw)
	}
	return abi.Route{Family: fam, Dst: p, Table: fib, Protocol: proto, Type: abi.RTNUnicast, RTFlags: flags, NextHops: []abi.NextHop{nh}}
}

func (k *fakeKernel) probe(context.Context) (probe, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.p, nil
}

// same reports whether r is the entry for dst (with the zone given by
// oif for link-local prefixes).
func same(r abi.Route, dst netip.Prefix, oif uint32) bool {
	if r.Dst != dst {
		return false
	}
	if needsZone(dst.Addr()) && oif != 0 {
		return r.NextHops[0].IfIndex == oif
	}
	return true
}

func (k *fakeKernel) dump(_ context.Context, family uint8, fib uint32) ([]abi.Route, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if fib >= k.p.fibs {
		return nil, kerr(syscall.EINVAL)
	}
	var out []abi.Route
	for _, r := range k.tables[fib] {
		if r.Family == family {
			out = append(out, r)
		}
	}
	return out, nil
}

func (k *fakeKernel) get(_ context.Context, dst netip.Prefix, fib uint32, exact bool, oif uint32) (abi.Route, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if fib >= k.p.fibs {
		return abi.Route{}, kerr(syscall.EINVAL)
	}
	best := -1
	for i, r := range k.tables[fib] {
		if exact {
			if same(r, dst, oif) {
				return selectPath(r), nil
			}
			continue
		}
		if r.Dst.Addr().Is4() == dst.Addr().Is4() && r.Dst.Contains(dst.Addr()) && (best < 0 || r.Dst.Bits() > k.tables[fib][best].Dst.Bits()) {
			if needsZone(r.Dst.Addr()) && oif != 0 && r.NextHops[0].IfIndex != oif {
				continue
			}
			best = i
		}
	}
	if best < 0 {
		return abi.Route{}, kerr(syscall.ESRCH)
	}
	return selectPath(k.tables[fib][best]), nil
}

// selectPath: a get reports one path of a multipath group, as the
// kernel's nhop_select_func does.
func selectPath(r abi.Route) abi.Route {
	if r.Multipath {
		r.Multipath = false
		r.NextHops = r.NextHops[:1:1]
	}
	return r
}

func (k *fakeKernel) newRoute(_ context.Context, w abi.Write, flags uint16) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.writeErr != nil {
		return k.writeErr
	}
	if w.Table >= k.p.fibs {
		return kerr(syscall.EINVAL)
	}
	nr := abi.Route{Family: abi.AFInet, Dst: w.Dst, Table: w.Table, Protocol: abi.RTProtStatic, Type: w.Type, RTFlags: abi.RTFlagsFor(w)}
	if w.Dst.Addr().Is6() {
		nr.Family = abi.AFInet6
	}
	nh := abi.NextHop{Gateway: w.Gateway, IfIndex: w.IfIndex, Weight: abi.DefaultWeight, RTFlags: nr.RTFlags, MTU: w.MTU}
	if w.Type != abi.RTNUnicast {
		nh = abi.NextHop{IfIndex: 1, Weight: abi.DefaultWeight, RTFlags: nr.RTFlags}
	} else if nh.IfIndex == 0 {
		nh.IfIndex = 2 // the kernel derives the interface from the gateway
	}
	if w.MTU != 0 {
		nr.RTFlags |= abi.RTFFixedMTU
		nh.RTFlags = nr.RTFlags
	}
	nr.NextHops = []abi.NextHop{nh}
	if len(w.Paths) > 0 {
		if !k.p.multipath {
			return kerr(syscall.ENOTSUP)
		}
		nr.Multipath = true
		nr.NextHops = nil
		for _, p := range w.Paths {
			oif := p.IfIndex
			if oif == 0 {
				oif = 2
			}
			nr.NextHops = append(nr.NextHops, abi.NextHop{Gateway: p.Gateway, IfIndex: oif, Weight: uint32(max(p.Weight, 1)), RTFlags: nr.RTFlags})
		}
		// The kernel keeps its own order.
		slices.Reverse(nr.NextHops)
	}
	t := k.tables[w.Table]
	for i, r := range t {
		if !same(r, w.Dst, w.IfIndex) {
			continue
		}
		switch {
		case flags&netlink.FlagExcl != 0:
			return kerr(syscall.EEXIST)
		case flags&netlink.FlagReplace != 0:
			if r.RTFlags&abi.RTFPinned != 0 {
				return kerr(syscall.EEXIST)
			}
			t[i] = nr
			return k.applied(nr, false)
		}
		return kerr(syscall.EEXIST)
	}
	if flags&netlink.FlagCreate == 0 {
		return kerr(syscall.ESRCH)
	}
	k.tables[w.Table] = append(t, nr)
	return k.applied(nr, false)
}

func (k *fakeKernel) applied(r abi.Route, del bool) error {
	k.writes++
	// The notification describes one path, as the kernel's does.
	k.notifyLocked(notification{route: selectPath(r), del: del})
	if k.lostReply {
		return errors.New("netlink: receive: i/o timeout")
	}
	return nil
}

func (k *fakeKernel) delRoute(_ context.Context, dst netip.Prefix, fib uint32, gw netip.Addr, oif uint32) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.writeErr != nil {
		return k.writeErr
	}
	t := k.tables[fib]
	for i, r := range t {
		if !same(r, dst, oif) {
			continue
		}
		if gw.IsValid() && r.NextHops[0].Gateway != gw {
			return kerr(syscall.ESRCH)
		}
		if r.RTFlags&abi.RTFPinned != 0 {
			return kerr(syscall.EADDRINUSE)
		}
		k.tables[fib] = append(t[:i:i], t[i+1:]...)
		return k.applied(r, true)
	}
	return kerr(syscall.ESRCH)
}

func (k *fakeKernel) interfaces() ([]iface, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return append([]iface(nil), k.ifs...), nil
}

func (k *fakeKernel) close() error { return nil }

type fakeSub struct {
	ch   chan notification
	done chan struct{}
	once sync.Once
}

func (k *fakeKernel) listen(groups []uint32, rcvbuf int) (eventSource, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	n := k.subCap
	if n == 0 {
		n = 64
	}
	s := &fakeSub{ch: make(chan notification, n), done: make(chan struct{})}
	k.subs = append(k.subs, s)
	return s, nil
}

// notifyLocked sends n to every listener, dropping it silently where
// the buffer is full (nl_send).
func (k *fakeKernel) notifyLocked(n notification) {
	for _, s := range k.subs {
		select {
		case <-s.done:
		case s.ch <- n:
		default:
			k.dropped++
		}
	}
}

func (k *fakeKernel) notify(n notification) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.notifyLocked(n)
}

func (s *fakeSub) receive(ctx context.Context) ([]notification, error) {
	var out []notification
	select {
	case n := <-s.ch:
		out = append(out, n)
	case <-s.done:
		return nil, netlink.ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	for range 31 {
		select {
		case n := <-s.ch:
			out = append(out, n)
		default:
			return out, nil
		}
	}
	return out, nil
}

func (s *fakeSub) close() error {
	s.once.Do(func() { close(s.done) })
	return nil
}

func (k *fakeKernel) openListeners() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	n := 0
	for _, s := range k.subs {
		select {
		case <-s.done:
		default:
			n++
		}
	}
	return n
}
