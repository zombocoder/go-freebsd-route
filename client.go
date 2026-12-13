package route

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/zombocoder/go-freebsd-route/internal/abi"
)

// Client reads and changes the routing tables of the local system (its
// VNET) over rtnetlink. It never changes the process's FIB: every request
// names its table. It is safe for concurrent use; changes through one
// Client are serialized, but other processes may change the tables at
// any time.
type Client struct {
	b    backend
	mu   sync.Mutex // serializes changes
	once sync.Once
	now  func() time.Time

	closeMu sync.RWMutex
	closed  bool

	// mpath: the kernel can hold multipath groups (last probe), so an
	// exact get must read the whole entry from a dump.
	mpath atomic.Bool
}

// New opens a NETLINK_ROUTE socket and a sysctl client. It changes
// nothing; it fails with ErrUnsupported off FreeBSD or without netlink.
func New() (*Client, error) {
	b, err := newNative()
	if err != nil {
		return nil, opErr("open", "", err)
	}
	return newWithBackend(b), nil
}

func newWithBackend(b backend) *Client {
	return &Client{b: b, now: time.Now}
}

// Close releases the sockets; it is safe to call more than once.
func (c *Client) Close() error {
	var err error
	c.once.Do(func() {
		c.closeMu.Lock()
		c.closed = true
		c.closeMu.Unlock()
		err = c.b.close()
	})
	return err
}

func (c *Client) use() (func(), error) {
	c.closeMu.RLock()
	if c.closed {
		c.closeMu.RUnlock()
		return nil, ErrClosed
	}
	return c.closeMu.RUnlock, nil
}

// Available reports what the kernel offers. It needs no privilege.
func (c *Client) Available(ctx context.Context) (Capabilities, error) {
	done, err := c.use()
	if err != nil {
		return Capabilities{}, opErr("probe", "", err)
	}
	defer done()
	p, err := c.b.probe(ctx)
	if err != nil {
		return Capabilities{}, opErr("probe", "", err)
	}
	return capsOf(p), nil
}

func capsOf(p probe) Capabilities {
	caps := Capabilities{
		Netlink:     p.netlink,
		FIBs:        p.fibs,
		Multipath:   p.multipath,
		IPv4ViaIPv6: p.ipv4ViaIPv6,
		Families:    []Family{FamilyIPv4},
		OSRelDate:   p.osreldate,
	}
	if p.inet6 {
		caps.Families = append(caps.Families, FamilyIPv6)
	}
	if p.osreldate != 0 && p.osreldate < 1400000 {
		caps.Reason = fmt.Sprintf("FreeBSD %d is older than 14.0, the oldest release this package supports", p.osreldate)
	}
	return caps
}

// FIBCount returns net.fibs, the number of tables (0 to FIBCount-1).
func (c *Client) FIBCount(ctx context.Context) (uint32, error) {
	done, err := c.use()
	if err != nil {
		return 0, opErr("fibs", "", err)
	}
	defer done()
	p, err := c.b.probe(ctx)
	if err != nil {
		return 0, opErr("fibs", "", err)
	}
	return p.fibs, nil
}

func (c *Client) ready(ctx context.Context) (probe, error) {
	p, err := c.b.probe(ctx)
	if err != nil {
		return p, err
	}
	c.mpath.Store(p.multipath)
	if caps := capsOf(p); caps.Reason != "" {
		return p, fmt.Errorf("%w: %s", ErrUnsupported, caps.Reason)
	}
	return p, nil
}

func checkFIB(p probe, fib uint32) error {
	if fib >= p.fibs {
		return fmt.Errorf("%w: fib %d: net.fibs is %d (tables 0 to %d)", ErrInvalid, fib, p.fibs, p.fibs-1)
	}
	return nil
}

func familiesOf(p probe, f Family) ([]uint8, error) {
	switch f {
	case FamilyIPv4:
		return []uint8{abi.AFInet}, nil
	case FamilyIPv6:
		if !p.inet6 {
			return nil, fmt.Errorf("%w: the kernel has no IPv6", ErrUnsupported)
		}
		return []uint8{abi.AFInet6}, nil
	case FamilyAll:
		if p.inet6 {
			return []uint8{abi.AFInet, abi.AFInet6}, nil
		}
		return []uint8{abi.AFInet}, nil
	}
	return nil, fmt.Errorf("%w: family %d", ErrInvalid, f)
}

// List returns the routes of the selected tables and families, sorted by
// table, family and destination. Every table and family is a separate
// dump: the kernel's "all tables" dump does not work (handle_rtm_dump
// passes RT_TABLE_UNSPEC on instead of each table), and a dump is not a
// snapshot of all tables at one instant. It needs no privilege; routes
// the caller may not see (another jail's) are left out by the kernel.
func (c *Client) List(ctx context.Context, f Filter) ([]Route, error) {
	done, err := c.use()
	if err != nil {
		return nil, opErr("list", "", err)
	}
	defer done()
	p, err := c.ready(ctx)
	if err != nil {
		return nil, opErr("list", "", err)
	}
	fams, err := familiesOf(p, f.Family)
	if err != nil {
		return nil, opErr("list", "", err)
	}
	fibs := make([]uint32, 0, p.fibs)
	if f.FIB != nil {
		if err := checkFIB(p, *f.FIB); err != nil {
			return nil, opErr("list", "", err)
		}
		fibs = append(fibs, *f.FIB)
	} else {
		for i := range p.fibs {
			fibs = append(fibs, i)
		}
	}
	ifs, err := c.b.interfaces()
	if err != nil {
		return nil, opErr("list", "", err)
	}
	var out []Route
	for _, fib := range fibs {
		for _, fam := range fams {
			rs, err := c.b.dump(ctx, fam, fib)
			if err != nil {
				return nil, opErr("list", "fib "+strconv.FormatUint(uint64(fib), 10), err)
			}
			for _, r := range rs {
				out = append(out, fromABI(r, ifs))
			}
		}
	}
	sortRoutes(out)
	return out, nil
}

func sortRoutes(rs []Route) {
	slices.SortStableFunc(rs, func(a, b Route) int {
		if c := cmp.Compare(a.FIB, b.FIB); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Destination.Addr().BitLen(), b.Destination.Addr().BitLen()); c != 0 {
			return c
		}
		if c := a.Destination.Addr().Compare(b.Destination.Addr()); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Destination.Bits(), b.Destination.Bits()); c != 0 {
			return c
		}
		return cmp.Compare(a.DestinationZone, b.DestinationZone)
	})
}

// Lookup returns the route the kernel uses for addr in fib: the longest
// matching prefix. For a multipath route the kernel reports the one path
// it selects for a zero flow id, not the whole group (use Get). A
// link-local addr needs its zone. It needs no privilege.
func (c *Client) Lookup(ctx context.Context, addr netip.Addr, fib uint32) (Route, error) {
	res := addr.String() + " fib " + strconv.FormatUint(uint64(fib), 10)
	done, err := c.use()
	if err != nil {
		return Route{}, opErr("lookup", res, err)
	}
	defer done()
	r, err := c.lookup(ctx, addr, fib)
	if err != nil {
		return Route{}, opErr("lookup", res, err)
	}
	return r, nil
}

func (c *Client) lookup(ctx context.Context, addr netip.Addr, fib uint32) (Route, error) {
	if !addr.IsValid() {
		return Route{}, fmt.Errorf("%w: no address", ErrInvalid)
	}
	addr = addr.Unmap()
	p, err := c.ready(ctx)
	if err != nil {
		return Route{}, err
	}
	if err := checkFIB(p, fib); err != nil {
		return Route{}, err
	}
	if addr.Is6() && !p.inet6 {
		return Route{}, fmt.Errorf("%w: the kernel has no IPv6", ErrUnsupported)
	}
	ifs, err := c.b.interfaces()
	if err != nil {
		return Route{}, err
	}
	idx, err := zoneIndex(addr, ifs)
	if err != nil {
		return Route{}, err
	}
	r, err := c.b.get(ctx, netip.PrefixFrom(addr.WithZone(""), addr.BitLen()), fib, false, idx)
	if err != nil {
		if errors.Is(err, syscall.ESRCH) {
			return Route{}, fmt.Errorf("%w: no route to %s in fib %d", ErrNotFound, addr, fib)
		}
		return Route{}, err
	}
	return fromABI(r, ifs), nil
}

// zoneIndex resolves a link-local address's zone to an interface index;
// 0 for an address without one.
func zoneIndex(a netip.Addr, ifs []iface) (uint32, error) {
	z := a.Zone()
	if !needsZone(a) {
		if z != "" {
			return 0, fmt.Errorf("%w: %s is not link-local and takes no zone", ErrInvalid, a)
		}
		return 0, nil
	}
	if z == "" {
		return 0, fmt.Errorf("%w: link-local %s needs its interface as zone", ErrInvalid, a)
	}
	i, ok := findIface(ifs, z)
	if !ok {
		return 0, fmt.Errorf("%w: no interface %s", ErrNotFound, z)
	}
	return uint32(i.Index), nil
}

// needsZone: link-local unicast and interface- or link-local multicast
// IPv6 addresses are ambiguous without an interface.
func needsZone(a netip.Addr) bool {
	return a.Is6() && (a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsInterfaceLocalMulticast())
}

func findIface(ifs []iface, name string) (iface, bool) {
	if n, err := strconv.Atoi(name); err == nil {
		for _, i := range ifs {
			if i.Index == n {
				return i, true
			}
		}
		return iface{}, false
	}
	for _, i := range ifs {
		if i.Name == name {
			return i, true
		}
	}
	return iface{}, false
}

func ifName(ifs []iface, idx uint32) string {
	for _, i := range ifs {
		if i.Index == int(idx) {
			return i.Name
		}
	}
	return strconv.FormatUint(uint64(idx), 10)
}

// Get returns the route with exactly this key (not the longest match).
// It needs no privilege.
func (c *Client) Get(ctx context.Context, k Key) (Route, error) {
	done, err := c.use()
	if err != nil {
		return Route{}, opErr("get", k.String(), err)
	}
	defer done()
	r, err := c.get(ctx, k)
	if err != nil {
		return Route{}, opErr("get", k.String(), err)
	}
	return r, nil
}

func (c *Client) get(ctx context.Context, k Key) (Route, error) {
	p, err := c.ready(ctx)
	if err != nil {
		return Route{}, err
	}
	ifs, err := c.b.interfaces()
	if err != nil {
		return Route{}, err
	}
	idx, err := checkKey(p, k, ifs)
	if err != nil {
		return Route{}, err
	}
	return c.getExact(ctx, k, idx, ifs)
}

// getExact reads one route; ErrNotFound when absent.
func (c *Client) getExact(ctx context.Context, k Key, idx uint32, ifs []iface) (Route, error) {
	r, err := c.b.get(ctx, k.Destination, k.FIB, true, idx)
	if err != nil {
		if errors.Is(err, syscall.ESRCH) {
			return Route{}, fmt.Errorf("%w: no route %s", ErrNotFound, k)
		}
		return Route{}, err
	}
	if c.mpath.Load() && len(r.NextHops) == 1 && r.NextHops[0].Gateway.IsValid() {
		// The kernel answers a get with one path of a multipath group
		// (handle_rtm_getroute calls nhop_select_func even for an exact
		// prefix), with no sign of the group; only a dump shows it.
		// Every path of a group has a gateway (create_nexthop_one), so
		// routes without one need no dump.
		if r, err = c.fromDump(ctx, r, idx); err != nil {
			return Route{}, err
		}
	}
	got := fromABI(r, ifs)
	if got.Destination != k.Destination {
		// The exact get answered with another prefix: treat as absent
		// rather than guess.
		return Route{}, fmt.Errorf("%w: no route %s (the kernel answered %s)", ErrNotFound, k, got.Destination)
	}
	return got, nil
}

// checkKey validates a key and resolves its zone.
func checkKey(p probe, k Key, ifs []iface) (uint32, error) {
	d := k.Destination
	if !d.IsValid() {
		return 0, fmt.Errorf("%w: no destination", ErrInvalid)
	}
	if d.Masked() != d {
		return 0, fmt.Errorf("%w: %s has host bits set (%s)", ErrInvalid, d, d.Masked())
	}
	if d.Addr().Is4In6() {
		return 0, fmt.Errorf("%w: %s is an IPv4-mapped prefix", ErrInvalid, d)
	}
	if d.Addr().Is6() && !p.inet6 {
		return 0, fmt.Errorf("%w: the kernel has no IPv6", ErrUnsupported)
	}
	if err := checkFIB(p, k.FIB); err != nil {
		return 0, err
	}
	a := d.Addr()
	if k.DestinationZone != "" {
		a = a.WithZone(k.DestinationZone)
	}
	if !needsZone(d.Addr()) && k.DestinationZone == "" {
		return 0, nil
	}
	return zoneIndex(a, ifs)
}

// fromABI turns a kernel route into a Route, naming interfaces and
// restoring the zones the kernel clears.
func fromABI(r abi.Route, ifs []iface) Route {
	out := Route{
		FIB:         r.Table,
		Destination: r.Dst,
		Origin:      Origin(r.Protocol),
		Flags:       Flags(r.RTFlags),
		Multipath:   r.Multipath,
	}
	switch r.Type {
	case abi.RTNUnicast:
		out.Type = TypeUnicast
	case abi.RTNBlackhole:
		out.Type = TypeBlackhole
	case abi.RTNProhibit, abi.RTNUnreachable:
		out.Type = TypeReject
	default:
		out.Type = TypeOther
	}
	for _, nh := range r.NextHops {
		name := ifName(ifs, nh.IfIndex)
		gw := nh.Gateway
		if gw.IsValid() && needsZone(gw) {
			gw = gw.WithZone(name)
		}
		out.NextHops = append(out.NextHops, NextHop{
			Gateway:        gw,
			Interface:      name,
			InterfaceIndex: nh.IfIndex,
			Weight:         nh.Weight,
			Flags:          Flags(nh.RTFlags),
		})
	}
	if len(r.NextHops) == 1 && r.NextHops[0].MTU != 0 {
		m := r.NextHops[0].MTU
		out.MTU = &m
	}
	if needsZone(r.Dst.Addr()) && len(out.NextHops) > 0 {
		out.DestinationZone = out.NextHops[0].Interface
	}
	return out
}

// fromDump finds the full entry of route r (with zone idx for a
// link-local prefix) in a dump of its table.
func (c *Client) fromDump(ctx context.Context, r abi.Route, idx uint32) (abi.Route, error) {
	rs, err := c.b.dump(ctx, r.Family, r.Table)
	if err != nil {
		return abi.Route{}, err
	}
	for _, d := range rs {
		if d.Dst != r.Dst {
			continue
		}
		if idx != 0 && needsZone(d.Dst.Addr()) && (len(d.NextHops) == 0 || d.NextHops[0].IfIndex != idx) {
			continue
		}
		return d, nil
	}
	return abi.Route{}, fmt.Errorf("%w: %s left fib %d between the get and the dump", ErrNotFound, r.Dst, r.Table)
}
