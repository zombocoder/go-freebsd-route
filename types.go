package route

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// Family selects IPv4, IPv6 or both.
type Family uint8

// Families.
const (
	FamilyAll Family = iota
	FamilyIPv4
	FamilyIPv6
)

// String returns "all", "inet" or "inet6".
func (f Family) String() string {
	switch f {
	case FamilyIPv4:
		return "inet"
	case FamilyIPv6:
		return "inet6"
	}
	return "all"
}

// MarshalText encodes the family as String does (so a []Family is a
// JSON list of names, not base64).
func (f Family) MarshalText() ([]byte, error) { return []byte(f.String()), nil }

// Type is what a route does with matching packets.
type Type string

// Route types. TypeOther is a type this package does not model, kept as
// the kernel reports it.
const (
	TypeUnicast   Type = "unicast"   // forward to the next hops
	TypeBlackhole Type = "blackhole" // drop silently (RTF_BLACKHOLE)
	TypeReject    Type = "reject"    // drop with an ICMP unreachable (RTF_REJECT)
	TypeOther     Type = "other"
)

// Origin is who installed a route (rtm_protocol).
type Origin uint8

// Origins the kernel interprets; values above OriginStatic come from
// routing daemons and are kept as given.
const (
	OriginUnspec   Origin = 0
	OriginRedirect Origin = 1 // ICMP redirect
	OriginKernel   Origin = 2 // the kernel (interface routes, ...)
	OriginBoot     Origin = 3
	OriginStatic   Origin = 4 // an administrator (route(8), this package)
)

// String names the origin, or gives its number.
func (o Origin) String() string {
	switch o {
	case OriginUnspec:
		return "unspec"
	case OriginRedirect:
		return "redirect"
	case OriginKernel:
		return "kernel"
	case OriginBoot:
		return "boot"
	case OriginStatic:
		return "static"
	}
	return fmt.Sprintf("proto%d", uint8(o))
}

// MarshalText encodes the origin as String does.
func (o Origin) MarshalText() ([]byte, error) { return []byte(o.String()), nil }

// UnmarshalText reads what MarshalText writes, so listed routes can be
// read back (writes ignore the origin).
func (o *Origin) UnmarshalText(b []byte) error {
	s := string(b)
	for v := range OriginStatic + 1 {
		if v.String() == s {
			*o = v
			return nil
		}
	}
	if n, ok := strings.CutPrefix(s, "proto"); ok {
		if v, err := strconv.ParseUint(n, 10, 8); err == nil {
			*o = Origin(v)
			return nil
		}
	}
	return fmt.Errorf("route: unknown origin %q", s)
}

// Flags are the kernel's route flags (RTF_*), kept whole, including
// flags this package has no name for.
type Flags uint32

// Route flags (sys/net/route.h).
const (
	FlagUp        Flags = 0x1
	FlagGateway   Flags = 0x2
	FlagHost      Flags = 0x4
	FlagReject    Flags = 0x8
	FlagDynamic   Flags = 0x10 // created by a redirect
	FlagModified  Flags = 0x20 // modified by a redirect
	FlagStatic    Flags = 0x800
	FlagBlackhole Flags = 0x1000
	FlagProto1    Flags = 0x8000
	FlagFixedMTU  Flags = 0x80000
	// FlagPinned marks the kernel's interface routes: they cannot be
	// replaced or deleted without force, which this package never uses.
	FlagPinned    Flags = 0x100000
	FlagLocal     Flags = 0x200000
	FlagBroadcast Flags = 0x400000
	FlagMulticast Flags = 0x800000
)

var flagNames = []struct {
	f Flags
	c string
}{
	{FlagUp, "U"}, {FlagGateway, "G"}, {FlagHost, "H"}, {FlagReject, "R"},
	{FlagDynamic, "D"}, {FlagModified, "M"}, {FlagStatic, "S"}, {FlagBlackhole, "B"},
	{FlagProto1, "1"}, {FlagFixedMTU, "m"}, {FlagPinned, "p"}, {FlagLocal, "l"},
	{FlagBroadcast, "b"}, {FlagMulticast, "c"},
}

// String uses netstat(1)'s letters (UGHS...), then any unnamed bits in
// hex.
func (f Flags) String() string {
	var b strings.Builder
	rest := f
	for _, n := range flagNames {
		if f&n.f != 0 {
			b.WriteString(n.c)
			rest &^= n.f
		}
	}
	if rest != 0 {
		fmt.Fprintf(&b, "+%#x", uint32(rest))
	}
	return b.String()
}

// MarshalText encodes the flags as String does.
func (f Flags) MarshalText() ([]byte, error) { return []byte(f.String()), nil }

// UnmarshalText reads what MarshalText writes (writes ignore the
// flags).
func (f *Flags) UnmarshalText(b []byte) error {
	s, rest, _ := strings.Cut(string(b), "+")
	var v Flags
	if rest != "" {
		n, err := strconv.ParseUint(rest, 0, 32)
		if err != nil {
			return fmt.Errorf("route: flags %q: %w", b, err)
		}
		v = Flags(n)
	}
next:
	for _, ch := range s {
		for _, n := range flagNames {
			if n.c == string(ch) {
				v |= n.f
				continue next
			}
		}
		return fmt.Errorf("route: unknown flag %q in %q", ch, b)
	}
	*f = v
	return nil
}

// NextHop is one path of a route.
type NextHop struct {
	// Gateway is invalid for a direct route (to an interface). A
	// link-local IPv6 gateway carries its interface as zone.
	Gateway netip.Addr `json:"gateway,omitzero"`
	// Interface sends the packets. On a write it may be empty when the
	// gateway is not link-local: the kernel picks the interface.
	Interface string `json:"interface,omitempty"`
	// InterfaceIndex is the kernel's index; reads always set it.
	InterfaceIndex uint32 `json:"interface_index,omitempty"`
	// Weight is the path's share in a multipath route (1 when single).
	Weight uint32 `json:"weight,omitempty"`
	// Flags are the path's flags (read only).
	Flags Flags `json:"flags,omitempty"`
}

// Route is one routing table entry.
type Route struct {
	// FIB is the table, 0-based.
	FIB uint32 `json:"fib"`
	// Destination is a masked prefix; 0.0.0.0/0 or ::/0 is the default
	// route.
	Destination netip.Prefix `json:"destination"`
	// DestinationZone is the interface of a link-local destination
	// (fe80::/64 exists once per interface); "" otherwise.
	DestinationZone string `json:"destination_zone,omitempty"`
	Type            Type   `json:"type"`
	// NextHops has one entry for a single-path route. Blackhole and
	// reject routes have the loopback interface as their only path.
	NextHops []NextHop `json:"next_hops"`
	// MTU is the route's fixed MTU; nil when it follows the interface.
	MTU *uint32 `json:"mtu,omitempty"`
	// Origin and Flags are read only: writes always install
	// OriginStatic routes with the flags route(8) would set.
	Origin Origin `json:"origin"`
	Flags  Flags  `json:"flags"`
	// Multipath: the kernel holds a next-hop group (even of one path).
	Multipath bool `json:"multipath,omitempty"`
}

// Key identifies a route: a table holds one entry per destination (with
// its zone for a link-local one).
type Key struct {
	FIB             uint32       `json:"fib"`
	Destination     netip.Prefix `json:"destination"`
	DestinationZone string       `json:"destination_zone,omitempty"`
}

// Key returns the route's key.
func (r Route) Key() Key {
	return Key{FIB: r.FIB, Destination: r.Destination, DestinationZone: r.DestinationZone}
}

// String formats the key as "fib 0 10.0.0.0/8".
func (k Key) String() string {
	s := fmt.Sprintf("fib %d %s", k.FIB, k.Destination)
	if k.DestinationZone != "" {
		s += "%" + k.DestinationZone
	}
	return s
}

// IsDefault reports whether the route is a default route.
func (r Route) IsDefault() bool { return r.Destination.Bits() == 0 }

// Filter selects routes for List.
type Filter struct {
	// FIB selects one table; nil lists every table.
	FIB    *uint32
	Family Family
}

// Capabilities is what the running kernel offers.
type Capabilities struct {
	// Netlink: NETLINK_ROUTE is available (FreeBSD 13.2 and later).
	Netlink bool `json:"netlink"`
	// FIBs is net.fibs, the number of tables in this VNET.
	FIBs uint32 `json:"fibs"`
	// Multipath: the kernel has ROUTE_MPATH and net.route.multipath is
	// on, so a destination can hold several next hops.
	Multipath bool `json:"multipath"`
	// IPv4ViaIPv6: an IPv4 route may use an IPv6 gateway
	// (net.route.ipv6_nexthop).
	IPv4ViaIPv6 bool     `json:"ipv4_via_ipv6"`
	Families    []Family `json:"families"`
	OSRelDate   int      `json:"osreldate"`
	// Reason says why the package cannot work here; "" when it can.
	Reason string `json:"reason,omitempty"`
}

// Action is what Ensure did or would do.
type Action string

// Actions.
const (
	ActionNone    Action = "none"    // the route is as wanted
	ActionAdd     Action = "add"     // the route was absent
	ActionReplace Action = "replace" // the route differed and is replaced in place
)

// EnsureOptions modify Ensure.
type EnsureOptions struct {
	// DryRun computes the action and writes nothing.
	DryRun bool
	// AllowDefault permits adding or replacing a default route; without
	// it Ensure refuses, since the default route usually carries the
	// management connection.
	AllowDefault bool
	// ReplaceForeign permits replacing a route this package would not
	// have installed (another origin than static, or pinned). Pinned
	// interface routes are refused even then.
	ReplaceForeign bool
}

// Result is the outcome of Ensure.
type Result struct {
	Key    Key    `json:"key"`
	Action Action `json:"action"`
	DryRun bool   `json:"dry_run"`
	// Before is the route found; nil when absent.
	Before *Route `json:"before,omitempty"`
	// After is the route read back; nil on a dry run or failure.
	After *Route `json:"after,omitempty"`
	// Differences lists what differed ("gateway 192.0.2.1 -> 192.0.2.9").
	Differences []string  `json:"differences,omitempty"`
	ObservedAt  time.Time `json:"observed_at"`
}
