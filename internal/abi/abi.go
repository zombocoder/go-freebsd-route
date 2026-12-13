// Package abi encodes and decodes FreeBSD's rtnetlink route messages
// (sys/netlink/route/route.h and rt.c, identical in 14.5 and 15.1 except
// that 15.1 also reports RTA_EXPIRES per next hop). The ABI probe
// (tests/abi/probe.c) checks every constant against the headers.
package abi

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"

	"github.com/zombocoder/go-freebsd-route/internal/netlink"
)

// Message types (NL_RTM_*).
const (
	RTMNewRoute = 24
	RTMDelRoute = 25
	RTMGetRoute = 26
	RTMNewLink  = 16
	RTMDelLink  = 17
	RTMNewAddr  = 20
	RTMDelAddr  = 21
)

// Groups (RTNLGRP_*).
const (
	GroupLink       = 1
	GroupIPv4Ifaddr = 5
	GroupIPv4Route  = 7
	GroupIPv6Ifaddr = 9
	GroupIPv6Route  = 11
)

// Address families.
const (
	AFInet  = 2  // AF_INET
	AFInet6 = 28 // AF_INET6
)

// Route attributes (NL_RTA_*).
const (
	RTADst       = 1
	RTAOif       = 4
	RTAGateway   = 5
	RTAMetrics   = 8
	RTAMultipath = 9
	RTAKnhID     = 10
	RTAWeight    = 13
	RTARTFlags   = 14
	RTATable     = 15
	RTAVia       = 18
	RTAExpires   = 23
	RTANhID      = 30

	RTAXMTU = 2 // NL_RTAX_MTU, inside RTA_METRICS
)

// Route types (rtm_type, RTN_*).
const (
	RTNUnspec      = 0
	RTNUnicast     = 1
	RTNBlackhole   = 6
	RTNUnreachable = 7
	RTNProhibit    = 8
)

// Origins (rtm_protocol, RTPROT_*): values above RTPROT_STATIC are kept
// by the kernel as given.
const (
	RTProtUnspec   = 0
	RTProtRedirect = 1
	RTProtKernel   = 2
	RTProtBoot     = 3
	RTProtStatic   = 4
)

// RTMFPrefix (rtm_flags) asks a get for the exact prefix instead of the
// longest match (handle_rtm_getroute).
const RTMFPrefix = 0x800

// Route flags (RTF_*, sys/net/route.h).
const (
	RTFUp        = 0x1
	RTFGateway   = 0x2
	RTFHost      = 0x4
	RTFReject    = 0x8
	RTFDynamic   = 0x10
	RTFModified  = 0x20
	RTFStatic    = 0x800
	RTFBlackhole = 0x1000
	RTFProto1    = 0x8000
	RTFFixedMTU  = 0x80000
	RTFPinned    = 0x100000
	RTFLocal     = 0x200000
	RTFBroadcast = 0x400000
	RTFMulticast = 0x800000
)

// TableAll is RT_TABLE_UNSPEC. FreeBSD's dump loop passes it on instead
// of each FIB (handle_rtm_dump), so it is never sent: dumps go FIB by
// FIB.
const TableAll = 0xffffffff

// RtmsgLen is sizeof(struct rtmsg); RtnexthopLen sizeof(struct rtnexthop).
const (
	RtmsgLen     = 12
	RtnexthopLen = 8
)

// ErrMalformed: the kernel's message does not decode.
var ErrMalformed = errors.New("abi: malformed route message")

// NextHop is one path.
type NextHop struct {
	Gateway netip.Addr // invalid for a direct (interface) route; no zone
	IfIndex uint32
	Weight  uint32
	RTFlags uint32 // the path's own flags (the route's when the same)
	MTU     uint32 // a fixed MTU (RTF_FIXEDMTU); 0 when none
	Expires uint32 // seconds left; 0 when none (15.x only)
}

// Route is one decoded RTM_NEWROUTE/RTM_DELROUTE.
type Route struct {
	Family    uint8
	Dst       netip.Prefix // no zone (the kernel clears it)
	Table     uint32
	Protocol  uint8
	Type      uint8
	RTFlags   uint32
	NhID      uint32 // user nexthop id (RTA_NH_ID), 0 when none
	KnhID     uint32 // kernel nexthop or group index
	Multipath bool   // from RTA_MULTIPATH
	NextHops  []NextHop
}

// DecodeRoute decodes the payload (rtmsg and attributes) of a route
// message.
func DecodeRoute(data []byte) (Route, error) {
	if len(data) < RtmsgLen {
		return Route{}, fmt.Errorf("%w: %d bytes", ErrMalformed, len(data))
	}
	r := Route{
		Family:   data[0],
		Table:    uint32(data[4]),
		Protocol: data[5],
		Type:     data[7],
	}
	plen := int(data[1])
	bits := 0
	switch r.Family {
	case AFInet:
		bits = 32
	case AFInet6:
		bits = 128
	default:
		return Route{}, fmt.Errorf("%w: family %d", ErrMalformed, r.Family)
	}
	if plen > bits {
		return Route{}, fmt.Errorf("%w: prefix length %d", ErrMalformed, plen)
	}
	attrs, err := netlink.ParseAttrs(data[RtmsgLen:])
	if err != nil {
		return Route{}, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	var nh NextHop
	haveDst := false
	weight := uint32(0)
	for _, a := range attrs {
		switch a.Type {
		case RTADst:
			addr, err := ip(a.Data, r.Family)
			if err != nil {
				return Route{}, err
			}
			p := netip.PrefixFrom(addr, plen)
			if p.Masked() != p {
				return Route{}, fmt.Errorf("%w: destination %v has host bits", ErrMalformed, p)
			}
			r.Dst, haveDst = p, true
		case RTATable:
			if r.Table, err = a.Uint32(); err != nil {
				return Route{}, malformed(err)
			}
		case RTAOif:
			if nh.IfIndex, err = a.Uint32(); err != nil {
				return Route{}, malformed(err)
			}
		case RTAGateway:
			if nh.Gateway, err = ip(a.Data, r.Family); err != nil {
				return Route{}, err
			}
		case RTAVia:
			if nh.Gateway, err = via(a.Data); err != nil {
				return Route{}, err
			}
		case RTARTFlags:
			if r.RTFlags, err = a.Uint32(); err != nil {
				return Route{}, malformed(err)
			}
		case RTAWeight:
			if weight, err = a.Uint32(); err != nil {
				return Route{}, malformed(err)
			}
		case RTAKnhID:
			if r.KnhID, err = a.Uint32(); err != nil {
				return Route{}, malformed(err)
			}
		case RTANhID:
			if r.NhID, err = a.Uint32(); err != nil {
				return Route{}, malformed(err)
			}
		case RTAExpires:
			if nh.Expires, err = a.Uint32(); err != nil {
				return Route{}, malformed(err)
			}
		case RTAMetrics:
			if nh.MTU, err = metricsMTU(a.Data); err != nil {
				return Route{}, err
			}
		case RTAMultipath:
			if r.NextHops, err = decodeMultipath(a.Data, r.Family); err != nil {
				return Route{}, err
			}
			r.Multipath = true
		}
	}
	if !haveDst {
		// FreeBSD always sends RTA_DST; without it the route is not
		// identifiable.
		return Route{}, fmt.Errorf("%w: no RTA_DST", ErrMalformed)
	}
	if r.Multipath {
		for i := range r.NextHops {
			if r.NextHops[i].RTFlags == 0 {
				r.NextHops[i].RTFlags = r.RTFlags
			}
		}
	} else {
		nh.RTFlags = r.RTFlags
		nh.Weight = weight
		if nh.Weight == 0 {
			nh.Weight = DefaultWeight
		}
		r.NextHops = []NextHop{nh}
	}
	return r, nil
}

// DefaultWeight is RT_DEFAULT_WEIGHT: the weight the kernel reports for a
// single path by omitting RTA_WEIGHT.
const DefaultWeight = 1

func malformed(err error) error { return fmt.Errorf("%w: %v", ErrMalformed, err) }

func ip(b []byte, family uint8) (netip.Addr, error) {
	switch {
	case family == AFInet && len(b) == 4:
		return netip.AddrFrom4([4]byte(b)), nil
	case family == AFInet6 && len(b) == 16:
		return netip.AddrFrom16([16]byte(b)), nil
	}
	return netip.Addr{}, fmt.Errorf("%w: %d-byte address for family %d", ErrMalformed, len(b), family)
}

// via decodes struct rtvia: an IPv6 gateway of an IPv4 route.
func via(b []byte) (netip.Addr, error) {
	if len(b) != 17 || b[0] != AFInet6 {
		return netip.Addr{}, fmt.Errorf("%w: RTA_VIA of %d bytes", ErrMalformed, len(b))
	}
	return netip.AddrFrom16([16]byte(b[1:])), nil
}

func metricsMTU(b []byte) (uint32, error) {
	attrs, err := netlink.ParseAttrs(b)
	if err != nil {
		return 0, malformed(err)
	}
	if a, ok := netlink.Find(attrs, RTAXMTU); ok {
		v, err := a.Uint32()
		if err != nil {
			return 0, malformed(err)
		}
		return v, nil
	}
	return 0, nil
}

// maxNextHops bounds RTA_MULTIPATH (the kernel's group limit is far
// lower).
const maxNextHops = 4096

func decodeMultipath(b []byte, family uint8) ([]NextHop, error) {
	var out []NextHop
	for len(b) > 0 {
		if len(b) < RtnexthopLen {
			return nil, fmt.Errorf("%w: short rtnexthop", ErrMalformed)
		}
		n := int(binary.NativeEndian.Uint16(b))
		if n < RtnexthopLen || n > len(b) {
			return nil, fmt.Errorf("%w: rtnexthop of %d bytes in %d", ErrMalformed, n, len(b))
		}
		if len(out) == maxNextHops {
			return nil, fmt.Errorf("%w: more than %d next hops", ErrMalformed, maxNextHops)
		}
		nh := NextHop{
			Weight:  uint32(b[3]),
			IfIndex: binary.NativeEndian.Uint32(b[4:8]),
		}
		attrs, err := netlink.ParseAttrs(b[RtnexthopLen:n])
		if err != nil {
			return nil, malformed(err)
		}
		for _, a := range attrs {
			switch a.Type {
			case RTAGateway:
				if nh.Gateway, err = ip(a.Data, family); err != nil {
					return nil, err
				}
			case RTAVia:
				if nh.Gateway, err = via(a.Data); err != nil {
					return nil, err
				}
			case RTARTFlags:
				if nh.RTFlags, err = a.Uint32(); err != nil {
					return nil, malformed(err)
				}
			case RTAMetrics:
				if nh.MTU, err = metricsMTU(a.Data); err != nil {
					return nil, err
				}
			case RTAExpires:
				if nh.Expires, err = a.Uint32(); err != nil {
					return nil, malformed(err)
				}
			}
		}
		out = append(out, nh)
		step := netlink.Align(n)
		if step > len(b) {
			step = len(b)
		}
		b = b[step:]
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: empty RTA_MULTIPATH", ErrMalformed)
	}
	return out, nil
}

func header(family uint8, plen int, table uint32, protocol, typ uint8, flags uint32) []byte {
	h := make([]byte, RtmsgLen)
	h[0] = family
	h[1] = byte(plen)
	if table < 255 {
		h[4] = byte(table)
	}
	h[5] = protocol
	h[7] = typ
	binary.NativeEndian.PutUint32(h[8:], flags)
	return h
}

func familyOf(a netip.Addr) uint8 {
	if a.Is4() {
		return AFInet
	}
	return AFInet6
}

func addrBytes(a netip.Addr) []byte {
	if a.Is4() {
		b := a.As4()
		return b[:]
	}
	b := a.As16()
	return b[:]
}

// EncodeDump is an RTM_GETROUTE dump of one FIB and family.
func EncodeDump(family uint8, table uint32) netlink.Message {
	b := netlink.NewBuilder(header(family, 0, table, 0, 0, 0))
	b.AddUint32(RTATable, table)
	d, _ := b.Bytes()
	return netlink.Message{Header: netlink.Header{Type: RTMGetRoute}, Data: d}
}

// EncodeGet is an RTM_GETROUTE for dst: the longest match of dst's
// address, or with exact the prefix itself. ifIndex (non-zero) scopes a
// link-local address, as the kernel needs (post_p_rtmsg).
func EncodeGet(dst netip.Prefix, table uint32, exact bool, ifIndex uint32) netlink.Message {
	var flags uint32
	plen := dst.Bits()
	if exact {
		flags = RTMFPrefix
	} else {
		plen = dst.Addr().BitLen()
	}
	b := netlink.NewBuilder(header(familyOf(dst.Addr()), plen, table, 0, 0, flags))
	b.AddUint32(RTATable, table)
	b.Add(RTADst, addrBytes(dst.Addr().WithZone("")))
	if ifIndex != 0 {
		b.AddUint32(RTAOif, ifIndex)
	}
	d, _ := b.Bytes()
	return netlink.Message{Header: netlink.Header{Type: RTMGetRoute}, Data: d}
}

// Write is a route to add, change or delete, already validated.
type Write struct {
	Dst     netip.Prefix // masked, no zone
	Table   uint32
	Type    uint8 // RTNUnicast, RTNBlackhole, RTNProhibit
	Gateway netip.Addr
	IfIndex uint32 // required for a link-local gateway and a direct route
	MTU     uint32
	Weight  uint32
	// Paths makes a multipath group (RTA_MULTIPATH), in place of
	// Gateway and IfIndex. Each path needs a gateway; weights are 1-255
	// (rtnh_hops).
	Paths []Path
}

// Path is one next hop of a multipath write.
type Path struct {
	Gateway netip.Addr
	IfIndex uint32
	Weight  uint8
}

// RTFlagsFor are the flags route(8) sends for such a route: up, static,
// and gateway, host, blackhole or reject as they apply.
func RTFlagsFor(w Write) uint32 {
	f := uint32(RTFUp | RTFStatic)
	if w.Gateway.IsValid() || len(w.Paths) > 0 {
		f |= RTFGateway
	}
	if w.Dst.IsSingleIP() {
		f |= RTFHost
	}
	switch w.Type {
	case RTNBlackhole:
		f |= RTFBlackhole
	case RTNProhibit, RTNUnreachable:
		f |= RTFReject
	}
	return f
}

// EncodeNew is an RTM_NEWROUTE with the given NLM_F_* flags (CREATE|EXCL
// to add, REPLACE to change).
func EncodeNew(w Write, nlFlags uint16) netlink.Message {
	b := netlink.NewBuilder(header(familyOf(w.Dst.Addr()), w.Dst.Bits(), w.Table, RTProtStatic, w.Type, 0))
	b.AddUint32(RTATable, w.Table)
	b.Add(RTADst, addrBytes(w.Dst.Addr()))
	if w.Gateway.IsValid() {
		if w.Gateway.Is4() == w.Dst.Addr().Is4() {
			b.Add(RTAGateway, addrBytes(w.Gateway.WithZone("")))
		} else {
			b.Add(RTAVia, append([]byte{AFInet6}, addrBytes(w.Gateway.WithZone(""))...))
		}
	}
	if w.IfIndex != 0 {
		b.AddUint32(RTAOif, w.IfIndex)
	}
	if len(w.Paths) > 0 {
		b.Add(RTAMultipath, encodeMultipath(w.Dst.Addr().Is4(), w.Paths))
	}
	b.AddUint32(RTARTFlags, RTFlagsFor(w))
	if w.MTU != 0 {
		b.Begin(RTAMetrics)
		b.AddUint32(RTAXMTU, w.MTU)
		b.End()
	}
	if w.Weight != 0 {
		b.AddUint32(RTAWeight, w.Weight)
	}
	d, _ := b.Bytes()
	return netlink.Message{Header: netlink.Header{Type: RTMNewRoute, Flags: nlFlags}, Data: d}
}

// encodeMultipath lays out struct rtnexthop entries, each followed by
// its gateway attribute, as the kernel's mpath_parser reads them.
func encodeMultipath(v4 bool, paths []Path) []byte {
	var out []byte
	for _, p := range paths {
		hdr := make([]byte, RtnexthopLen)
		hdr[3] = p.Weight
		binary.NativeEndian.PutUint32(hdr[4:], p.IfIndex)
		b := netlink.NewBuilder(hdr)
		if p.Gateway.Is4() == v4 {
			b.Add(RTAGateway, addrBytes(p.Gateway.WithZone("")))
		} else {
			b.Add(RTAVia, append([]byte{AFInet6}, addrBytes(p.Gateway.WithZone(""))...))
		}
		e, _ := b.Bytes()
		binary.NativeEndian.PutUint16(e, uint16(len(e)))
		out = append(out, e...)
	}
	return out
}

// EncodeDel is an RTM_DELROUTE of dst in table; a gateway or interface
// narrows it to that path (path_match_func).
func EncodeDel(dst netip.Prefix, table uint32, gw netip.Addr, ifIndex uint32) netlink.Message {
	b := netlink.NewBuilder(header(familyOf(dst.Addr()), dst.Bits(), table, 0, 0, 0))
	b.AddUint32(RTATable, table)
	b.Add(RTADst, addrBytes(dst.Addr().WithZone("")))
	if gw.IsValid() {
		if gw.Is4() == dst.Addr().Is4() {
			b.Add(RTAGateway, addrBytes(gw.WithZone("")))
		} else {
			b.Add(RTAVia, append([]byte{AFInet6}, addrBytes(gw.WithZone(""))...))
		}
	}
	if ifIndex != 0 {
		b.AddUint32(RTAOif, ifIndex)
	}
	d, _ := b.Bytes()
	return netlink.Message{Header: netlink.Header{Type: RTMDelRoute}, Data: d}
}
