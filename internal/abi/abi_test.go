package abi

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"

	"github.com/zombocoder/go-freebsd-route/internal/netlink"
)

// kernelRoute builds what dump_px writes for a single-path route.
func kernelRoute(dst netip.Prefix, table uint32, gw netip.Addr, oif, flags uint32, mtu uint32) []byte {
	fam := uint8(AFInet)
	if dst.Addr().Is6() {
		fam = AFInet6
	}
	b := netlink.NewBuilder(header(fam, dst.Bits(), table, RTProtStatic, RTNUnicast, 0))
	b.AddUint32(RTATable, table)
	b.Add(RTADst, addrBytes(dst.Addr()))
	if gw.IsValid() {
		b.Add(RTAGateway, addrBytes(gw))
	}
	b.AddUint32(RTAKnhID, 7)
	b.AddUint32(RTARTFlags, flags)
	if mtu != 0 {
		b.Begin(RTAMetrics)
		b.AddUint32(RTAXMTU, mtu)
		b.End()
	}
	b.AddUint32(RTAOif, oif)
	d, _ := b.Bytes()
	return d
}

func TestDecodeSingle(t *testing.T) {
	d := kernelRoute(netip.MustParsePrefix("10.20.0.0/16"), 3, netip.MustParseAddr("192.0.2.1"), 2, RTFUp|RTFGateway|RTFStatic|RTFFixedMTU, 1400)
	r, err := DecodeRoute(d)
	if err != nil {
		t.Fatal(err)
	}
	if r.Dst.String() != "10.20.0.0/16" || r.Table != 3 || r.Protocol != RTProtStatic || r.KnhID != 7 || r.Multipath || len(r.NextHops) != 1 {
		t.Fatalf("%+v", r)
	}
	nh := r.NextHops[0]
	if nh.Gateway.String() != "192.0.2.1" || nh.IfIndex != 2 || nh.MTU != 1400 || nh.Weight != DefaultWeight || nh.RTFlags != r.RTFlags {
		t.Fatalf("%+v", nh)
	}
	// A direct IPv6 route; FIB above 255 is only in RTA_TABLE.
	d = kernelRoute(netip.MustParsePrefix("2001:db8::/64"), 300, netip.Addr{}, 4, RTFUp, 0)
	if r, err = DecodeRoute(d); err != nil || r.Table != 300 || r.NextHops[0].Gateway.IsValid() || r.NextHops[0].IfIndex != 4 {
		t.Fatalf("%+v %v", r, err)
	}
}

func TestDecodeMultipath(t *testing.T) {
	b := netlink.NewBuilder(header(AFInet, 0, 0, RTProtStatic, RTNUnicast, 0))
	b.AddUint32(RTATable, 0)
	b.Add(RTADst, []byte{0, 0, 0, 0})
	b.AddUint32(RTAKnhID, 9)
	b.AddUint32(RTARTFlags, RTFUp|RTFGateway|RTFStatic)
	var mp []byte
	for i, gw := range []string{"192.0.2.1", "192.0.2.2"} {
		inner := netlink.NewBuilder(nil)
		inner.Add(RTAGateway, addrBytes(netip.MustParseAddr(gw)))
		if i == 1 {
			inner.AddUint32(RTARTFlags, RTFUp|RTFGateway)
		}
		attrs, _ := inner.Bytes()
		nh := make([]byte, RtnexthopLen)
		binary.NativeEndian.PutUint16(nh, uint16(RtnexthopLen+len(attrs)))
		nh[3] = byte(10 * (i + 1))
		binary.NativeEndian.PutUint32(nh[4:], uint32(2+i))
		mp = append(mp, append(nh, attrs...)...)
	}
	b.Add(RTAMultipath, mp)
	d, _ := b.Bytes()
	r, err := DecodeRoute(d)
	if err != nil {
		t.Fatal(err)
	}
	if !r.Multipath || len(r.NextHops) != 2 || r.Dst.String() != "0.0.0.0/0" {
		t.Fatalf("%+v", r)
	}
	a, c := r.NextHops[0], r.NextHops[1]
	if a.Gateway.String() != "192.0.2.1" || a.Weight != 10 || a.IfIndex != 2 || a.RTFlags != r.RTFlags {
		t.Errorf("first %+v", a)
	}
	if c.Gateway.String() != "192.0.2.2" || c.Weight != 20 || c.IfIndex != 3 || c.RTFlags != RTFUp|RTFGateway {
		t.Errorf("second %+v", c)
	}
}

func TestDecodeMalformed(t *testing.T) {
	good := kernelRoute(netip.MustParsePrefix("10.0.0.0/8"), 0, netip.Addr{}, 1, RTFUp, 0)
	bad := map[string][]byte{
		"short":   good[:5],
		"family":  append([]byte{99}, good[1:]...),
		"plen":    append([]byte{AFInet, 33}, good[2:]...),
		"no dst":  header(AFInet, 8, 0, 0, 0, 0),
		"hostbit": kernelRoute(netip.PrefixFrom(netip.MustParseAddr("10.0.0.1"), 8), 0, netip.Addr{}, 1, RTFUp, 0),
	}
	// A 16-byte destination in an IPv4 route.
	b := netlink.NewBuilder(header(AFInet, 8, 0, 0, 0, 0))
	b.Add(RTADst, make([]byte, 16))
	bad["dst size"], _ = b.Bytes()
	// A truncated multipath entry.
	b = netlink.NewBuilder(header(AFInet, 0, 0, 0, 0, 0))
	b.Add(RTADst, make([]byte, 4))
	b.Add(RTAMultipath, []byte{20, 0, 0, 0, 1, 0, 0, 0})
	bad["mpath"], _ = b.Bytes()
	for name, d := range bad {
		if _, err := DecodeRoute(d); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestEncode(t *testing.T) {
	w := Write{Dst: netip.MustParsePrefix("2001:db8:1::/48"), Table: 1, Type: RTNUnicast,
		Gateway: netip.MustParseAddr("fe80::1"), IfIndex: 5, MTU: 1280}
	m := EncodeNew(w, netlink.FlagCreate|netlink.FlagExcl)
	if m.Header.Type != RTMNewRoute || m.Header.Flags != netlink.FlagCreate|netlink.FlagExcl {
		t.Fatalf("%+v", m.Header)
	}
	if m.Data[0] != AFInet6 || m.Data[1] != 48 || m.Data[4] != 1 || m.Data[5] != RTProtStatic || m.Data[7] != RTNUnicast {
		t.Fatalf("rtmsg % x", m.Data[:RtmsgLen])
	}
	attrs, err := netlink.ParseAttrs(m.Data[RtmsgLen:])
	if err != nil {
		t.Fatal(err)
	}
	want := map[uint16]bool{RTATable: true, RTADst: true, RTAGateway: true, RTAOif: true, RTARTFlags: true, RTAMetrics: true}
	for _, a := range attrs {
		if !want[a.Type] {
			t.Errorf("unexpected attribute %d", a.Type)
		}
		delete(want, a.Type)
	}
	if len(want) != 0 {
		t.Errorf("missing %v", want)
	}
	if f, _ := netlink.Find(attrs, RTARTFlags); true {
		v, _ := f.Uint32()
		if v != RTFUp|RTFStatic|RTFGateway {
			t.Errorf("flags %#x", v)
		}
	}
	// What the kernel would dump back decodes to the same route.
	r, err := DecodeRoute(m.Data)
	if err != nil || r.Dst != w.Dst || r.Table != 1 || r.NextHops[0].Gateway != w.Gateway || r.NextHops[0].MTU != 1280 {
		t.Fatalf("%+v %v", r, err)
	}
	// A blackhole host route.
	bh := EncodeNew(Write{Dst: netip.MustParsePrefix("198.51.100.7/32"), Type: RTNBlackhole, IfIndex: 1}, netlink.FlagReplace)
	attrs, _ = netlink.ParseAttrs(bh.Data[RtmsgLen:])
	f, _ := netlink.Find(attrs, RTARTFlags)
	if v, _ := f.Uint32(); v != RTFUp|RTFStatic|RTFHost|RTFBlackhole {
		t.Errorf("blackhole flags %#x", v)
	}
	// Exact get sets RTM_F_PREFIX and the prefix length; lookup uses the
	// full length.
	g := EncodeGet(netip.MustParsePrefix("10.0.0.0/8"), 2, true, 0)
	if g.Data[1] != 8 || binary.NativeEndian.Uint32(g.Data[8:]) != RTMFPrefix {
		t.Errorf("exact get % x", g.Data[:RtmsgLen])
	}
	if l := EncodeGet(netip.PrefixFrom(netip.MustParseAddr("10.1.2.3"), 32), 2, false, 0); l.Data[1] != 32 || binary.NativeEndian.Uint32(l.Data[8:]) != 0 {
		t.Errorf("lookup % x", l.Data[:RtmsgLen])
	}
	// An IPv4 route over an IPv6 gateway uses RTA_VIA.
	v := EncodeNew(Write{Dst: netip.MustParsePrefix("10.9.0.0/16"), Type: RTNUnicast, Gateway: netip.MustParseAddr("fe80::2"), IfIndex: 3}, netlink.FlagCreate)
	attrs, _ = netlink.ParseAttrs(v.Data[RtmsgLen:])
	if a, ok := netlink.Find(attrs, RTAVia); !ok || len(a.Data) != 17 || a.Data[0] != AFInet6 {
		t.Errorf("via %+v", a)
	}
	if r, err := DecodeRoute(v.Data); err != nil || r.NextHops[0].Gateway.String() != "fe80::2" {
		t.Errorf("via decode %+v %v", r, err)
	}
	del := EncodeDel(netip.MustParsePrefix("10.9.0.0/16"), 4, netip.MustParseAddr("192.0.2.9"), 0)
	if del.Header.Type != RTMDelRoute || del.Data[4] != 4 {
		t.Errorf("del %+v", del)
	}
}

func FuzzDecode(f *testing.F) {
	f.Add(kernelRoute(netip.MustParsePrefix("10.0.0.0/8"), 1, netip.MustParseAddr("10.0.0.1"), 1, RTFUp|RTFGateway, 1500))
	f.Add(kernelRoute(netip.MustParsePrefix("2001:db8::/32"), 0, netip.Addr{}, 2, RTFUp, 0))
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := DecodeRoute(b)
		if err != nil {
			return
		}
		if !r.Dst.IsValid() || len(r.NextHops) == 0 {
			t.Fatalf("decoded without destination or path: %+v", r)
		}
	})
}

func TestEncodeMultipath(t *testing.T) {
	w := Write{Dst: netip.MustParsePrefix("10.80.0.0/16"), Table: 1, Type: RTNUnicast, Paths: []Path{
		{Gateway: netip.MustParseAddr("192.0.2.2"), Weight: 1},
		{Gateway: netip.MustParseAddr("192.0.2.3"), IfIndex: 4, Weight: 3},
		{Gateway: netip.MustParseAddr("2001:db8::2"), Weight: 255},
	}}
	m := EncodeNew(w, netlink.FlagReplace)
	attrs, err := netlink.ParseAttrs(m.Data[RtmsgLen:])
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := netlink.Find(attrs, RTAGateway); ok {
		t.Error("a group write has no top-level gateway")
	}
	if f, _ := netlink.Find(attrs, RTARTFlags); true {
		if v, _ := f.Uint32(); v != RTFUp|RTFStatic|RTFGateway {
			t.Errorf("flags %#x", v)
		}
	}
	mp, ok := netlink.Find(attrs, RTAMultipath)
	if !ok {
		t.Fatal("no RTA_MULTIPATH")
	}
	nhs, err := decodeMultipath(mp.Data, AFInet)
	if err != nil || len(nhs) != 3 {
		t.Fatalf("%v %v", nhs, err)
	}
	for i, p := range w.Paths {
		if nhs[i].Gateway != p.Gateway || nhs[i].IfIndex != p.IfIndex || nhs[i].Weight != uint32(p.Weight) {
			t.Errorf("path %d: %+v, want %+v", i, nhs[i], p)
		}
	}
}
