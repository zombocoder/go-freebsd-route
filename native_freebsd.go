//go:build freebsd

package route

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"

	"github.com/zombocoder/go-freebsd-route/internal/abi"
	"github.com/zombocoder/go-freebsd-route/internal/netlink"
	"github.com/zombocoder/go-freebsd-sysctl"
)

type nativeBackend struct {
	nl  *netlink.Conn
	sys *sysctl.Client
}

func newNative() (backend, error) {
	s, err := sysctl.New()
	if err != nil {
		return nil, err
	}
	nl, err := netlink.Dial(netlink.ProtoRoute)
	if err != nil {
		s.Close()
		return nil, err
	}
	return &nativeBackend{nl: nl, sys: s}, nil
}

func (b *nativeBackend) probe(ctx context.Context) (probe, error) {
	p := probe{netlink: true}
	v, err := b.sys.GetUint(ctx, "net.fibs")
	if err != nil {
		return p, err
	}
	if v == 0 || v > 1<<16 {
		return p, fmt.Errorf("%w: net.fibs is %d", ErrABI, v)
	}
	p.fibs = uint32(v)
	if ok, err := b.sys.Exists(ctx, "net.route.multipath"); err != nil {
		return p, err
	} else if ok {
		m, err := b.sys.GetUint(ctx, "net.route.multipath")
		if err != nil {
			return p, err
		}
		p.multipath = m != 0
	}
	if ok, err := b.sys.Exists(ctx, "net.route.ipv6_nexthop"); err != nil {
		return p, err
	} else if ok {
		m, err := b.sys.GetUint(ctx, "net.route.ipv6_nexthop")
		if err != nil {
			return p, err
		}
		p.ipv4ViaIPv6 = m != 0
	}
	if p.inet6, err = b.sys.Exists(ctx, "net.inet6"); err != nil {
		return p, err
	}
	r, err := b.sys.GetInt(ctx, "kern.osreldate")
	if err != nil {
		return p, err
	}
	p.osreldate = int(r)
	return p, nil
}

func (b *nativeBackend) dump(ctx context.Context, family uint8, fib uint32) ([]abi.Route, error) {
	msgs, err := b.nl.Dump(ctx, abi.EncodeDump(family, fib))
	if err != nil {
		return nil, err
	}
	out := make([]abi.Route, 0, len(msgs))
	for _, m := range msgs {
		if m.Header.Type != abi.RTMNewRoute {
			return nil, fmt.Errorf("%w: message type %d in a route dump", netlink.ErrMalformed, m.Header.Type)
		}
		r, err := abi.DecodeRoute(m.Data)
		if err != nil {
			return nil, err
		}
		if r.Family != family || r.Table != fib {
			return nil, fmt.Errorf("%w: dump of fib %d family %d returned fib %d family %d", abi.ErrMalformed, fib, family, r.Table, r.Family)
		}
		out = append(out, r)
	}
	return out, nil
}

func (b *nativeBackend) get(ctx context.Context, dst netip.Prefix, fib uint32, exact bool, ifIndex uint32) (abi.Route, error) {
	msgs, err := b.nl.Execute(ctx, abi.EncodeGet(dst, fib, exact, ifIndex))
	if err != nil {
		return abi.Route{}, err
	}
	if len(msgs) != 1 || msgs[0].Header.Type != abi.RTMNewRoute {
		return abi.Route{}, fmt.Errorf("%w: %d replies to a route get", netlink.ErrMalformed, len(msgs))
	}
	return abi.DecodeRoute(msgs[0].Data)
}

func (b *nativeBackend) newRoute(ctx context.Context, w abi.Write, nlFlags uint16) error {
	_, err := b.nl.Execute(ctx, abi.EncodeNew(w, nlFlags))
	return err
}

func (b *nativeBackend) delRoute(ctx context.Context, dst netip.Prefix, fib uint32, gw netip.Addr, ifIndex uint32) error {
	_, err := b.nl.Execute(ctx, abi.EncodeDel(dst, fib, gw, ifIndex))
	return err
}

func (b *nativeBackend) interfaces() ([]iface, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	out := make([]iface, 0, len(ifs))
	for _, i := range ifs {
		x := iface{Index: i.Index, Name: i.Name, Flags: i.Flags}
		addrs, err := i.Addrs()
		if err != nil && !errors.Is(err, syscall.ENXIO) {
			return nil, err
		}
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(n.IP); ok {
					bits, _ := n.Mask.Size()
					x.Addrs = append(x.Addrs, netip.PrefixFrom(ip.Unmap(), bits))
				}
			}
		}
		out = append(out, x)
	}
	return out, nil
}

func (b *nativeBackend) close() error {
	err := b.nl.Close()
	if e := b.sys.Close(); err == nil {
		err = e
	}
	return err
}

func (b *nativeBackend) listen(groups []uint32, rcvbuf int) (eventSource, error) {
	l, err := netlink.Listen(netlink.ProtoRoute, rcvbuf, groups...)
	if err != nil {
		return nil, err
	}
	return nativeEvents{l}, nil
}

type nativeEvents struct{ l *netlink.Listener }

func (e nativeEvents) receive(ctx context.Context) ([]notification, error) {
	msgs, err := e.l.Receive(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]notification, 0, len(msgs))
	for _, m := range msgs {
		switch m.Header.Type {
		case abi.RTMNewRoute, abi.RTMDelRoute:
			r, err := abi.DecodeRoute(m.Data)
			if err != nil {
				out = append(out, notification{malformed: true})
				continue
			}
			out = append(out, notification{del: m.Header.Type == abi.RTMDelRoute, route: r, seq: m.Header.Seq})
		case abi.RTMNewLink, abi.RTMDelLink:
			out = append(out, notification{link: true})
		}
	}
	return out, nil
}

func (e nativeEvents) close() error { return e.l.Close() }
