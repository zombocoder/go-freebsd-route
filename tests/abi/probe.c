/*
 * ABI probe for go-freebsd-route: prints the sizes, offsets and
 * constants the Go code hard-codes, as "name value" lines. A test
 * oracle only; the library does not use C.
 *
 *   cc -o probe probe.c && ./probe
 */
#include <sys/param.h>
#include <sys/types.h>
#include <sys/socket.h>

#include <netinet/in.h>
#include <net/if.h>
#include <netlink/netlink.h>
#include <netlink/netlink_route.h>
/* Hide the routing socket's RTA_* names, which clash with netlink's. */
#define NETLINK_COMPAT
#include <net/route.h>

#include <stddef.h>
#include <stdio.h>

#define P(name, v) printf("%s %lu\n", name, (unsigned long)(v))
#define C(x) P(#x, x)

int
main(void)
{
	P("sizeof.nlmsghdr", sizeof(struct nlmsghdr));
	P("sizeof.nlattr", sizeof(struct nlattr));
	P("sizeof.sockaddr_nl", sizeof(struct sockaddr_nl));
	P("offsetof.nl_pid", offsetof(struct sockaddr_nl, nl_pid));
	P("sizeof.rtmsg", sizeof(struct rtmsg));
	P("offsetof.rtm_dst_len", offsetof(struct rtmsg, rtm_dst_len));
	P("offsetof.rtm_table", offsetof(struct rtmsg, rtm_table));
	P("offsetof.rtm_protocol", offsetof(struct rtmsg, rtm_protocol));
	P("offsetof.rtm_type", offsetof(struct rtmsg, rtm_type));
	P("offsetof.rtm_flags", offsetof(struct rtmsg, rtm_flags));
	P("sizeof.rtnexthop", sizeof(struct rtnexthop));
	P("offsetof.rtnh_hops", offsetof(struct rtnexthop, rtnh_hops));
	P("offsetof.rtnh_ifindex", offsetof(struct rtnexthop, rtnh_ifindex));
	P("sizeof.rtvia", sizeof(struct rtvia));

	C(AF_NETLINK); C(NETLINK_ROUTE); C(SOL_NETLINK);
	C(NETLINK_ADD_MEMBERSHIP); C(NETLINK_CAP_ACK); C(NETLINK_EXT_ACK);
	C(AF_INET); C(AF_INET6);
	C(NLM_F_REQUEST); C(NLM_F_MULTI); C(NLM_F_ACK); C(NLM_F_DUMP);
	C(NLM_F_DUMP_INTR); C(NLM_F_REPLACE); C(NLM_F_EXCL); C(NLM_F_CREATE);
	C(NLM_F_APPEND); C(NLM_F_ACK_TLVS);
	C(NLMSG_NOOP); C(NLMSG_ERROR); C(NLMSG_DONE);
	C(NLA_F_NESTED); C(NLA_F_NET_BYTEORDER);

	C(NL_RTM_NEWROUTE); C(NL_RTM_DELROUTE); C(NL_RTM_GETROUTE);
	C(NL_RTM_NEWLINK); C(NL_RTM_DELLINK);
	C(NL_RTM_NEWADDR); C(NL_RTM_DELADDR);
	C(RTNLGRP_LINK); C(RTNLGRP_IPV4_IFADDR); C(RTNLGRP_IPV4_ROUTE);
	C(RTNLGRP_IPV6_IFADDR); C(RTNLGRP_IPV6_ROUTE);

	C(NL_RTA_DST); C(NL_RTA_OIF); C(NL_RTA_GATEWAY); C(NL_RTA_METRICS);
	C(NL_RTA_MULTIPATH); C(NL_RTA_KNH_ID); C(NL_RTA_WEIGHT);
	C(NL_RTA_RTFLAGS); C(NL_RTA_TABLE); C(NL_RTA_VIA); C(NL_RTA_EXPIRES);
	C(NL_RTA_NH_ID); C(NL_RTAX_MTU);
	C(RTN_UNSPEC); C(RTN_UNICAST); C(RTN_BLACKHOLE); C(RTN_UNREACHABLE);
	C(RTN_PROHIBIT);
	C(RTPROT_UNSPEC); C(RTPROT_REDIRECT); C(RTPROT_KERNEL); C(RTPROT_BOOT);
	C(RTPROT_STATIC);
	C(RTM_F_PREFIX); C(RT_TABLE_UNSPEC);

	C(RTF_UP); C(RTF_GATEWAY); C(RTF_HOST); C(RTF_REJECT); C(RTF_DYNAMIC);
	C(RTF_MODIFIED); C(RTF_STATIC); C(RTF_BLACKHOLE); C(RTF_PROTO1);
	C(RTF_FIXEDMTU); C(RTF_PINNED); C(RTF_LOCAL); C(RTF_BROADCAST);
	C(RTF_MULTICAST);
	C(RT_DEFAULT_WEIGHT);
	return (0);
}
