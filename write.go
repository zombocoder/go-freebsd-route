package route

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/zombocoder/go-freebsd-route/internal/abi"
	"github.com/zombocoder/go-freebsd-route/internal/netlink"
)

// WriteOptions modify Add, Change and Delete.
type WriteOptions struct {
	// AllowDefault permits changing or deleting a default route, which
	// usually carries the management connection; adding one where none
	// exists is always allowed.
	AllowDefault bool
}

// readBackTimeout bounds the read that settles a write whose
// acknowledgement was lost.
const readBackTimeout = 3 * time.Second

// prepared is a validated write.
type prepared struct {
	key   Key
	zone  uint32 // destination zone's interface index
	w     abi.Write
	route Route // the request, normalized
}

// prepare validates a route to write and resolves its interfaces.
func (c *Client) prepare(ctx context.Context, r Route) (prepared, []iface, error) {
	p, err := c.ready(ctx)
	if err != nil {
		return prepared{}, nil, err
	}
	ifs, err := c.b.interfaces()
	if err != nil {
		return prepared{}, nil, err
	}
	zone, err := checkKey(p, r.Key(), ifs)
	if err != nil {
		return prepared{}, nil, err
	}
	r.NextHops = slices.Clone(r.NextHops) // normalized below; the caller's stays as is
	if r.Type == "" {
		r.Type = TypeUnicast
	}
	w := abi.Write{Dst: r.Destination, Table: r.FIB}
	switch r.Type {
	case TypeUnicast:
		w.Type = abi.RTNUnicast
	case TypeBlackhole:
		w.Type = abi.RTNBlackhole
	case TypeReject:
		w.Type = abi.RTNProhibit
	default:
		return prepared{}, nil, fmt.Errorf("%w: route type %q", ErrInvalid, r.Type)
	}
	if r.MTU != nil {
		if *r.MTU < 68 || *r.MTU > 65535 || (r.Destination.Addr().Is6() && *r.MTU < 1280) {
			return prepared{}, nil, fmt.Errorf("%w: MTU %d", ErrInvalid, *r.MTU)
		}
		w.MTU = *r.MTU
	}
	switch {
	case r.Type != TypeUnicast:
		// The kernel sends blackhole and reject routes to the loopback
		// interface itself (nhop_set_blackhole).
		if len(r.NextHops) > 1 || len(r.NextHops) == 1 && (r.NextHops[0].Gateway.IsValid() || r.NextHops[0].Interface != "") {
			return prepared{}, nil, fmt.Errorf("%w: a %s route takes no gateway or interface", ErrInvalid, r.Type)
		}
		if r.DestinationZone != "" {
			return prepared{}, nil, fmt.Errorf("%w: a %s route to a link-local destination", ErrInvalid, r.Type)
		}
		r.NextHops = nil
	case len(r.NextHops) == 0:
		return prepared{}, nil, fmt.Errorf("%w: a unicast route needs a gateway or an interface", ErrInvalid)
	case len(r.NextHops) == 1:
		nh, idx, err := c.normHop(p, r, r.NextHops[0], ifs, false)
		if err != nil {
			return prepared{}, nil, err
		}
		r.NextHops[0] = nh
		w.Gateway, w.IfIndex = nh.Gateway.WithZone(""), idx
		if zone != 0 && idx != zone {
			return prepared{}, nil, fmt.Errorf("%w: destination zone %s differs from the interface %s", ErrInvalid, r.DestinationZone, ifName(ifs, idx))
		}
		if zone != 0 && idx == 0 {
			w.IfIndex = zone
		}
	default:
		if err := c.prepareGroup(p, &r, &w, ifs); err != nil {
			return prepared{}, nil, err
		}
	}
	return prepared{key: r.Key(), zone: zone, w: w, route: r}, ifs, nil
}

// normHop validates one next hop and returns it as reads report it:
// interface resolved, gateway unmapped, a link-local gateway zoned with
// its interface's name, weight 1 when unset.
func (c *Client) normHop(p probe, r Route, nh NextHop, ifs []iface, multi bool) (NextHop, uint32, error) {
	idx, err := c.checkNextHop(p, r, nh, ifs, multi)
	if err != nil {
		return NextHop{}, 0, err
	}
	out := NextHop{Gateway: nh.Gateway.Unmap(), InterfaceIndex: idx, Weight: nh.Weight}
	if idx != 0 {
		out.Interface = ifName(ifs, idx)
	}
	if out.Gateway.IsValid() && needsZone(out.Gateway) {
		out.Gateway = out.Gateway.WithZone(ifName(ifs, idx))
	}
	if out.Weight == 0 {
		out.Weight = 1
	}
	return out, idx, nil
}

// maxPaths bounds a multipath write (the kernel's own limit may be
// lower and is reported as its error).
const maxPaths = 64

// prepareGroup validates a multipath route: unicast, every path a
// distinct gateway, weights 1-255, no MTU (the kernel sets no metrics
// on group members).
func (c *Client) prepareGroup(p probe, r *Route, w *abi.Write, ifs []iface) error {
	switch {
	case !p.multipath:
		return fmt.Errorf("%w: %d next hops, but the kernel has no multipath (ROUTE_MPATH, net.route.multipath)", ErrUnsupported, len(r.NextHops))
	case len(r.NextHops) > maxPaths:
		return fmt.Errorf("%w: %d next hops (at most %d)", ErrInvalid, len(r.NextHops), maxPaths)
	case r.MTU != nil:
		return fmt.Errorf("%w: an MTU on a multipath route", ErrUnsupported)
	case r.DestinationZone != "":
		return fmt.Errorf("%w: a multipath route to a link-local destination", ErrUnsupported)
	}
	seen := map[string]bool{}
	for i, nh := range r.NextHops {
		if !nh.Gateway.IsValid() {
			return fmt.Errorf("%w: next hop %d: every path of a multipath route needs a gateway", ErrInvalid, i)
		}
		if nh.Weight > 255 {
			return fmt.Errorf("%w: next hop %d: weight %d (1-255)", ErrInvalid, i, nh.Weight)
		}
		n, idx, err := c.normHop(p, *r, nh, ifs, true)
		if err != nil {
			return fmt.Errorf("next hop %d: %w", i, err)
		}
		id := n.Gateway.String() + "/" + n.Interface
		if seen[id] {
			return fmt.Errorf("%w: next hop %s given twice", ErrInvalid, addrString(n.Gateway))
		}
		seen[id] = true
		r.NextHops[i] = n
		w.Paths = append(w.Paths, abi.Path{Gateway: n.Gateway.WithZone(""), IfIndex: idx, Weight: uint8(n.Weight)})
	}
	return nil
}

func (c *Client) checkNextHop(p probe, r Route, nh NextHop, ifs []iface, multi bool) (uint32, error) {
	var idx uint32
	if nh.Interface != "" {
		i, ok := findIface(ifs, nh.Interface)
		if !ok {
			return 0, fmt.Errorf("%w: no interface %s", ErrNotFound, nh.Interface)
		}
		idx = uint32(i.Index)
	}
	if nh.InterfaceIndex != 0 && idx != 0 && nh.InterfaceIndex != idx {
		return 0, fmt.Errorf("%w: interface %s is index %d, not %d", ErrInvalid, nh.Interface, idx, nh.InterfaceIndex)
	}
	if nh.Weight > 1 && !multi {
		return 0, fmt.Errorf("%w: a weight on a single-path route", ErrInvalid)
	}
	gw := nh.Gateway
	if !gw.IsValid() {
		if idx == 0 {
			return 0, fmt.Errorf("%w: a unicast route needs a gateway or an interface", ErrInvalid)
		}
		return idx, nil // direct route
	}
	gw = gw.Unmap()
	switch {
	case gw.IsUnspecified(), gw.IsMulticast(), gw.Is4() && gw == netip.AddrFrom4([4]byte{255, 255, 255, 255}):
		return 0, fmt.Errorf("%w: gateway %s", ErrInvalid, gw)
	case r.Destination.Addr().Is6() && gw.Is4():
		return 0, fmt.Errorf("%w: an IPv6 route with IPv4 gateway %s", ErrInvalid, gw)
	case r.Destination.Addr().Is4() && gw.Is6() && !p.ipv4ViaIPv6:
		return 0, fmt.Errorf("%w: an IPv4 route via IPv6 needs net.route.ipv6_nexthop=1", ErrUnsupported)
	}
	if needsZone(gw) {
		zi, err := zoneIndex(gw, ifs)
		if err != nil && idx != 0 && gw.Zone() == "" {
			zi, err = idx, nil // the interface supplies the zone
		}
		if err != nil {
			return 0, err
		}
		if idx != 0 && zi != idx {
			return 0, fmt.Errorf("%w: gateway zone %s differs from interface %s", ErrInvalid, gw.Zone(), nh.Interface)
		}
		return zi, nil
	}
	if gw.Zone() != "" {
		return 0, fmt.Errorf("%w: %s is not link-local and takes no zone", ErrInvalid, gw)
	}
	return idx, nil
}

// differences compares a wanted route with one read back. Fields the
// request left open (the interface of a gateway route, the MTU) are not
// compared.
func differences(want, got Route) []string {
	var d []string
	if want.Type != got.Type {
		d = append(d, fmt.Sprintf("type %s -> %s", got.Type, want.Type))
	}
	if want.MTU != nil && (got.MTU == nil || *got.MTU != *want.MTU) {
		d = append(d, fmt.Sprintf("mtu %s -> %d", mtuString(got.MTU), *want.MTU))
	}
	if want.MTU == nil && got.MTU != nil {
		d = append(d, fmt.Sprintf("mtu %d -> interface", *got.MTU))
	}
	if want.Type != TypeUnicast || got.Type != TypeUnicast {
		return d
	}
	if len(want.NextHops) == 1 {
		if len(got.NextHops) != 1 || got.Multipath {
			return append(d, fmt.Sprintf("next hops %d -> 1", len(got.NextHops)))
		}
		return append(d, hopDifferences(want.NextHops[0], got.NextHops[0], false)...)
	}
	if len(got.NextHops) != len(want.NextHops) {
		return append(d, fmt.Sprintf("next hops %d -> %d", len(got.NextHops), len(want.NextHops)))
	}
	// The kernel keeps a group in its own order: compare sorted.
	ws, gs := sortedHops(want.NextHops), sortedHops(got.NextHops)
	for i := range ws {
		d = append(d, hopDifferences(ws[i], gs[i], true)...)
	}
	return d
}

func hopDifferences(w, g NextHop, weights bool) []string {
	var d []string
	if w.Gateway != g.Gateway {
		d = append(d, fmt.Sprintf("gateway %s -> %s", addrString(g.Gateway), addrString(w.Gateway)))
	}
	if w.InterfaceIndex != 0 && w.InterfaceIndex != g.InterfaceIndex {
		d = append(d, fmt.Sprintf("interface %s -> %s", g.Interface, w.Interface))
	}
	if weights && max(w.Weight, 1) != max(g.Weight, 1) {
		d = append(d, fmt.Sprintf("weight of %s %d -> %d", addrString(w.Gateway), max(g.Weight, 1), max(w.Weight, 1)))
	}
	return d
}

func sortedHops(hs []NextHop) []NextHop {
	out := slices.Clone(hs)
	slices.SortFunc(out, func(a, b NextHop) int {
		if c := a.Gateway.Compare(b.Gateway); c != 0 {
			return c
		}
		return int(a.InterfaceIndex) - int(b.InterfaceIndex)
	})
	return out
}

func mtuString(m *uint32) string {
	if m == nil {
		return "interface"
	}
	return fmt.Sprint(*m)
}

func addrString(a netip.Addr) string {
	if !a.IsValid() {
		return "direct"
	}
	return a.String()
}

// isKernelReply: the kernel answered (with an error); anything else
// (I/O, cancellation) leaves the outcome of a sent change unknown.
func isKernelReply(err error) bool {
	var ne *netlink.Error
	return errors.As(err, &ne)
}

// settle reads a key back after a change whose reply was lost: the
// change happened when the table holds what was wanted (or nothing, for
// a delete).
func (c *Client) settle(k Key, zone uint32, ifs []iface, want *Route, cause error) (Route, error) {
	ctx, cancel := context.WithTimeout(context.Background(), readBackTimeout)
	defer cancel()
	got, err := c.getExact(ctx, k, zone, ifs)
	switch {
	case want == nil && errors.Is(err, ErrNotFound):
		return Route{}, nil
	case want != nil && err == nil && len(differences(*want, got)) == 0:
		return got, nil
	}
	return Route{}, errors.Join(ErrIndeterminate, fmt.Errorf("no reply to the change (%w), and the table does not show it", cause))
}

// Add installs a route that must not exist yet (NLM_F_CREATE|EXCL, so
// it never replaces one) and returns it as read back. It needs
// PRIV_NET_ROUTE. A route that exists fails with ErrConflict.
func (c *Client) Add(ctx context.Context, r Route) (Route, error) {
	done, err := c.use()
	if err != nil {
		return Route{}, opErr("add", r.Key().String(), err)
	}
	defer done()
	c.mu.Lock()
	defer c.mu.Unlock()
	got, err := c.add(ctx, r)
	if err != nil {
		return Route{}, opErr("add", r.Key().String(), err)
	}
	return got, nil
}

func (c *Client) add(ctx context.Context, r Route) (Route, error) {
	pr, ifs, err := c.prepare(ctx, r)
	if err != nil {
		return Route{}, err
	}
	return c.write(ctx, pr, ifs, netlink.FlagCreate|netlink.FlagExcl)
}

// write sends a new or replacing route and reads it back.
func (c *Client) write(ctx context.Context, pr prepared, ifs []iface, flags uint16) (Route, error) {
	if err := c.b.newRoute(ctx, pr.w, flags); err != nil {
		if !isKernelReply(err) {
			return c.settle(pr.key, pr.zone, ifs, &pr.route, err)
		}
		return Route{}, err
	}
	got, err := c.getExact(ctx, pr.key, pr.zone, ifs)
	if err != nil {
		return Route{}, errors.Join(ErrIndeterminate, fmt.Errorf("written, but the read-back failed: %w", err))
	}
	if d := differences(pr.route, got); len(d) > 0 {
		return got, fmt.Errorf("%w: the kernel holds something else than was written (%v); another writer?", ErrConflict, d)
	}
	return got, nil
}

// Change replaces route old with new in place (NLM_F_REPLACE: no moment
// without a route). Both must have the same key, and the table must
// still hold old: a route changed by someone else since it was read
// fails with ErrConflict. Interface (pinned) routes cannot be changed.
func (c *Client) Change(ctx context.Context, old, new Route, opts WriteOptions) (Route, error) {
	done, err := c.use()
	if err != nil {
		return Route{}, opErr("change", new.Key().String(), err)
	}
	defer done()
	c.mu.Lock()
	defer c.mu.Unlock()
	got, err := c.change(ctx, old, new, opts)
	if err != nil {
		return Route{}, opErr("change", new.Key().String(), err)
	}
	return got, nil
}

func (c *Client) change(ctx context.Context, old, new Route, opts WriteOptions) (Route, error) {
	if old.Key() != new.Key() {
		return Route{}, fmt.Errorf("%w: %s and %s are different routes", ErrInvalid, old.Key(), new.Key())
	}
	pr, ifs, err := c.prepare(ctx, new)
	if err != nil {
		return Route{}, err
	}
	cur, err := c.getExact(ctx, pr.key, pr.zone, ifs)
	if err != nil {
		return Route{}, err
	}
	if err := c.guard(cur, opts.AllowDefault, true); err != nil {
		return Route{}, err
	}
	if d := differences(normalize(old), cur); len(d) > 0 {
		return Route{}, fmt.Errorf("%w: the route changed since it was read (%v)", ErrConflict, d)
	}
	return c.write(ctx, pr, ifs, netlink.FlagReplace)
}

// normalize fills a route read earlier so differences can compare it.
func normalize(r Route) Route {
	if r.Type == "" {
		r.Type = TypeUnicast
	}
	return r
}

// guard refuses changes to pinned routes, default routes without
// permission, and routes of another origin unless foreignOK.
func (c *Client) guard(cur Route, allowDefault, foreignOK bool) error {
	switch {
	case cur.Flags&FlagPinned != 0:
		return fmt.Errorf("%w: %s is an interface route (pinned); change the interface's address instead", ErrConflict, cur.Key())
	case cur.IsDefault() && !allowDefault:
		return fmt.Errorf("%w: %s is a default route; set AllowDefault to change it", ErrConflict, cur.Key())
	case !foreignOK && cur.Origin != OriginStatic:
		return fmt.Errorf("%w: %s was installed by %s, not as a static route; set ReplaceForeign", ErrConflict, cur.Key(), cur.Origin)
	}
	return nil
}

// Delete removes route r, which the table must still hold as given (a
// route changed since it was read fails with ErrConflict). Interface
// (pinned) routes are refused.
func (c *Client) Delete(ctx context.Context, r Route, opts WriteOptions) error {
	done, err := c.use()
	if err != nil {
		return opErr("delete", r.Key().String(), err)
	}
	defer done()
	c.mu.Lock()
	defer c.mu.Unlock()
	return opErr("delete", r.Key().String(), c.delete(ctx, r, opts))
}

func (c *Client) delete(ctx context.Context, r Route, opts WriteOptions) error {
	p, err := c.ready(ctx)
	if err != nil {
		return err
	}
	ifs, err := c.b.interfaces()
	if err != nil {
		return err
	}
	zone, err := checkKey(p, r.Key(), ifs)
	if err != nil {
		return err
	}
	cur, err := c.getExact(ctx, r.Key(), zone, ifs)
	if err != nil {
		return err
	}
	if err := c.guard(cur, opts.AllowDefault, true); err != nil {
		return err
	}
	if d := differences(normalize(r), cur); len(d) > 0 {
		return fmt.Errorf("%w: the route changed since it was read (%v)", ErrConflict, d)
	}
	var gw netip.Addr
	idx := zone
	if cur.Type == TypeUnicast && len(cur.NextHops) == 1 {
		gw = cur.NextHops[0].Gateway.WithZone("")
		idx = cur.NextHops[0].InterfaceIndex
	}
	if err := c.b.delRoute(ctx, r.Destination, r.FIB, gw, idx); err != nil {
		if !isKernelReply(err) {
			_, err = c.settle(r.Key(), zone, ifs, nil, err)
		}
		return err
	}
	if _, err := c.getExact(ctx, r.Key(), zone, ifs); err == nil {
		return fmt.Errorf("%w: %s is still in the table after the delete", ErrConflict, r.Key())
	} else if !errors.Is(err, ErrNotFound) {
		return errors.Join(ErrIndeterminate, fmt.Errorf("deleted, but the read-back failed: %w", err))
	}
	return nil
}

// Ensure makes the table hold route r: it adds it when absent, replaces
// it in place when it differs, and does nothing when it matches. Fields
// left open (a gateway route's interface, the MTU when nil) are not
// compared. It refuses default routes without AllowDefault, routes of
// another origin without ReplaceForeign, and pinned interface routes.
func (c *Client) Ensure(ctx context.Context, r Route, opts EnsureOptions) (Result, error) {
	done, err := c.use()
	if err != nil {
		return Result{}, opErr("ensure", r.Key().String(), err)
	}
	defer done()
	c.mu.Lock()
	defer c.mu.Unlock()
	res, err := c.ensure(ctx, r, opts)
	if err != nil {
		return res, opErr("ensure", r.Key().String(), err)
	}
	return res, nil
}

func (c *Client) ensure(ctx context.Context, r Route, opts EnsureOptions) (Result, error) {
	res := Result{Key: r.Key(), DryRun: opts.DryRun, Action: ActionNone, ObservedAt: c.now()}
	pr, ifs, err := c.prepare(ctx, r)
	if err != nil {
		return res, err
	}
	cur, err := c.getExact(ctx, pr.key, pr.zone, ifs)
	var flags uint16
	switch {
	case errors.Is(err, ErrNotFound):
		if r.IsDefault() && !opts.AllowDefault {
			return res, fmt.Errorf("%w: adding a default route needs AllowDefault", ErrConflict)
		}
		res.Action, flags = ActionAdd, netlink.FlagCreate|netlink.FlagExcl
	case err != nil:
		return res, err
	default:
		res.Before = &cur
		res.Differences = differences(pr.route, cur)
		if len(res.Differences) == 0 {
			res.After = &cur
			return res, nil
		}
		if err := c.guard(cur, opts.AllowDefault, opts.ReplaceForeign); err != nil {
			return res, err
		}
		res.Action, flags = ActionReplace, netlink.FlagReplace
	}
	if opts.DryRun {
		return res, nil
	}
	got, err := c.write(ctx, pr, ifs, flags)
	if err != nil {
		return res, err
	}
	res.After = &got
	return res, nil
}
