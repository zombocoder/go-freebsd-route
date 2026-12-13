//go:build freebsd

package route

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/zombocoder/go-freebsd-route/internal/abi"
	"github.com/zombocoder/go-freebsd-route/internal/netlink"
)

// runProbe builds and runs tests/abi/probe.c against the installed
// headers.
func runProbe(t *testing.T) map[string]uint64 {
	t.Helper()
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Skip("no C compiler: the ABI probe needs cc")
	}
	bin := filepath.Join(t.TempDir(), "probe")
	if out, err := exec.Command(cc, "-o", bin, "tests/abi/probe.c").CombinedOutput(); err != nil {
		t.Fatalf("cc: %v\n%s", err, out)
	}
	out, err := exec.Command(bin).Output()
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	nums := map[string]uint64{}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		k, v, _ := strings.Cut(sc.Text(), " ")
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			t.Fatalf("%s: %v", k, err)
		}
		nums[k] = n
	}
	return nums
}

// TestABIProbe compares every size, offset and constant the Go code
// hard-codes with the C headers.
func TestABIProbe(t *testing.T) {
	nums := runProbe(t)
	want := map[string]uint64{
		"sizeof.nlmsghdr":       netlink.HeaderLen,
		"sizeof.nlattr":         4,
		"sizeof.sockaddr_nl":    12,
		"offsetof.nl_pid":       4,
		"sizeof.rtmsg":          abi.RtmsgLen,
		"offsetof.rtm_dst_len":  1,
		"offsetof.rtm_table":    4,
		"offsetof.rtm_protocol": 5,
		"offsetof.rtm_type":     7,
		"offsetof.rtm_flags":    8,
		"sizeof.rtnexthop":      abi.RtnexthopLen,
		"offsetof.rtnh_hops":    3,
		"offsetof.rtnh_ifindex": 4,
		"sizeof.rtvia":          1, // sa_family_t is one byte

		"AF_NETLINK":             netlink.AFNetlink,
		"NETLINK_ROUTE":          netlink.ProtoRoute,
		"SOL_NETLINK":            netlink.SolNetlink,
		"NETLINK_ADD_MEMBERSHIP": netlink.OptAddMembership,
		"NETLINK_CAP_ACK":        netlink.OptCapAck,
		"NETLINK_EXT_ACK":        netlink.OptExtAck,
		"AF_INET":                abi.AFInet,
		"AF_INET6":               abi.AFInet6,
		"NLM_F_REQUEST":          netlink.FlagRequest,
		"NLM_F_MULTI":            netlink.FlagMulti,
		"NLM_F_ACK":              netlink.FlagAck,
		"NLM_F_DUMP":             netlink.FlagDump,
		"NLM_F_DUMP_INTR":        netlink.FlagDumpIntr,
		"NLM_F_REPLACE":          netlink.FlagReplace,
		"NLM_F_EXCL":             netlink.FlagExcl,
		"NLM_F_CREATE":           netlink.FlagCreate,
		"NLM_F_APPEND":           netlink.FlagAppend,
		"NLM_F_ACK_TLVS":         netlink.FlagAckTLVs,
		"NLMSG_NOOP":             netlink.TypeNoop,
		"NLMSG_ERROR":            netlink.TypeError,
		"NLMSG_DONE":             netlink.TypeDone,
		"NLA_F_NESTED":           netlink.AttrNested,
		"NLA_F_NET_BYTEORDER":    netlink.AttrByteOrder,

		"NL_RTM_NEWROUTE":     abi.RTMNewRoute,
		"NL_RTM_DELROUTE":     abi.RTMDelRoute,
		"NL_RTM_GETROUTE":     abi.RTMGetRoute,
		"NL_RTM_NEWLINK":      abi.RTMNewLink,
		"NL_RTM_DELLINK":      abi.RTMDelLink,
		"NL_RTM_NEWADDR":      abi.RTMNewAddr,
		"NL_RTM_DELADDR":      abi.RTMDelAddr,
		"RTNLGRP_LINK":        abi.GroupLink,
		"RTNLGRP_IPV4_IFADDR": abi.GroupIPv4Ifaddr,
		"RTNLGRP_IPV4_ROUTE":  abi.GroupIPv4Route,
		"RTNLGRP_IPV6_IFADDR": abi.GroupIPv6Ifaddr,
		"RTNLGRP_IPV6_ROUTE":  abi.GroupIPv6Route,

		"NL_RTA_DST":       abi.RTADst,
		"NL_RTA_OIF":       abi.RTAOif,
		"NL_RTA_GATEWAY":   abi.RTAGateway,
		"NL_RTA_METRICS":   abi.RTAMetrics,
		"NL_RTA_MULTIPATH": abi.RTAMultipath,
		"NL_RTA_KNH_ID":    abi.RTAKnhID,
		"NL_RTA_WEIGHT":    abi.RTAWeight,
		"NL_RTA_RTFLAGS":   abi.RTARTFlags,
		"NL_RTA_TABLE":     abi.RTATable,
		"NL_RTA_VIA":       abi.RTAVia,
		"NL_RTA_EXPIRES":   abi.RTAExpires,
		"NL_RTA_NH_ID":     abi.RTANhID,
		"NL_RTAX_MTU":      abi.RTAXMTU,
		"RTN_UNSPEC":       abi.RTNUnspec,
		"RTN_UNICAST":      abi.RTNUnicast,
		"RTN_BLACKHOLE":    abi.RTNBlackhole,
		"RTN_UNREACHABLE":  abi.RTNUnreachable,
		"RTN_PROHIBIT":     abi.RTNProhibit,
		"RTPROT_UNSPEC":    abi.RTProtUnspec,
		"RTPROT_REDIRECT":  abi.RTProtRedirect,
		"RTPROT_KERNEL":    abi.RTProtKernel,
		"RTPROT_BOOT":      abi.RTProtBoot,
		"RTPROT_STATIC":    abi.RTProtStatic,
		"RTM_F_PREFIX":     abi.RTMFPrefix,
		"RT_TABLE_UNSPEC":  abi.TableAll,

		"RTF_UP":            abi.RTFUp,
		"RTF_GATEWAY":       abi.RTFGateway,
		"RTF_HOST":          abi.RTFHost,
		"RTF_REJECT":        abi.RTFReject,
		"RTF_DYNAMIC":       abi.RTFDynamic,
		"RTF_MODIFIED":      abi.RTFModified,
		"RTF_STATIC":        abi.RTFStatic,
		"RTF_BLACKHOLE":     abi.RTFBlackhole,
		"RTF_PROTO1":        abi.RTFProto1,
		"RTF_FIXEDMTU":      abi.RTFFixedMTU,
		"RTF_PINNED":        abi.RTFPinned,
		"RTF_LOCAL":         abi.RTFLocal,
		"RTF_BROADCAST":     abi.RTFBroadcast,
		"RTF_MULTICAST":     abi.RTFMulticast,
		"RT_DEFAULT_WEIGHT": abi.DefaultWeight,
	}
	// The public flags mirror the kernel's.
	public := map[string]Flags{
		"RTF_UP": FlagUp, "RTF_GATEWAY": FlagGateway, "RTF_HOST": FlagHost, "RTF_REJECT": FlagReject,
		"RTF_DYNAMIC": FlagDynamic, "RTF_MODIFIED": FlagModified, "RTF_STATIC": FlagStatic,
		"RTF_BLACKHOLE": FlagBlackhole, "RTF_PROTO1": FlagProto1, "RTF_FIXEDMTU": FlagFixedMTU,
		"RTF_PINNED": FlagPinned, "RTF_LOCAL": FlagLocal, "RTF_BROADCAST": FlagBroadcast,
		"RTF_MULTICAST": FlagMulticast,
	}
	for k, w := range want {
		got, ok := nums[k]
		switch {
		case !ok:
			t.Errorf("probe did not print %s", k)
		case got != w:
			t.Errorf("%s = %d, Go has %d", k, got, w)
		}
	}
	for k, f := range public {
		if nums[k] != uint64(f) {
			t.Errorf("%s = %#x, Flags has %#x", k, nums[k], uint32(f))
		}
	}
	for k := range nums {
		if _, ok := want[k]; !ok {
			t.Errorf("probe printed %s, which the test does not check", k)
		}
	}
	writeEvidence(t, "abi.json", map[string]any{"constants": nums, "checked": len(want)})
}

// writeEvidence stores JSON evidence in ROUTE_EVIDENCE_DIR.
func writeEvidence(t *testing.T, name string, v map[string]any) {
	dir := os.Getenv("ROUTE_EVIDENCE_DIR")
	if dir == "" {
		return
	}
	for _, k := range []string{"kern.osrelease", "kern.osreldate", "hw.machine_arch"} {
		if out, err := exec.Command("sysctl", "-n", k).Output(); err == nil {
			v[k] = strings.TrimSpace(string(out))
		}
	}
	if out, err := exec.Command("freebsd-version", "-ku").Output(); err == nil {
		v["freebsd-version"] = strings.Fields(string(out))
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), append(b, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}
