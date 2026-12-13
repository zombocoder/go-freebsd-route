package route

import (
	"context"
	"net"
	"net/netip"

	"github.com/zombocoder/go-freebsd-route/internal/abi"
)

// backend is the kernel as the client sees it: the native one over
// netlink and sysctl, or the fake in the tests.
type backend interface {
	probe(ctx context.Context) (probe, error)
	// dump lists one FIB of one family (AF_INET or AF_INET6).
	dump(ctx context.Context, family uint8, fib uint32) ([]abi.Route, error)
	// get returns the longest match of dst's address, or the exact
	// prefix; ifIndex scopes a link-local address.
	get(ctx context.Context, dst netip.Prefix, fib uint32, exact bool, ifIndex uint32) (abi.Route, error)
	newRoute(ctx context.Context, w abi.Write, nlFlags uint16) error
	delRoute(ctx context.Context, dst netip.Prefix, fib uint32, gw netip.Addr, ifIndex uint32) error
	interfaces() ([]iface, error)
	// listen opens a separate socket for notifications of the given
	// groups (RTNLGRP_*), with a receive buffer of rcvbuf bytes.
	listen(groups []uint32, rcvbuf int) (eventSource, error)
	close() error
}

// eventSource delivers notifications.
type eventSource interface {
	receive(ctx context.Context) ([]notification, error)
	close() error
}

// notification is one kernel announcement: a route added, changed or
// removed, an interface change, or a message that did not decode.
type notification struct {
	del       bool
	route     abi.Route
	seq       uint32
	link      bool
	malformed bool
}

// probe is what the kernel offers.
type probe struct {
	netlink     bool
	fibs        uint32
	multipath   bool
	ipv4ViaIPv6 bool
	inet6       bool
	osreldate   int
}

// iface is an interface as the client needs it.
type iface struct {
	Index int
	Name  string
	Flags net.Flags
	Addrs []netip.Prefix
}
