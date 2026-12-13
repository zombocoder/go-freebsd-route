# Architecture

```
routectl ──► route.Client ──► backend ──► internal/netlink (socket, requests, dumps)
                 │                    └─► internal/abi (rtmsg codec)
                 └─ validation, guards,     go-freebsd-sysctl (net.fibs, ...)
                    read-back, Ensure
```

- `internal/netlink`: one `NETLINK_ROUTE` socket per client.
  Requests are numbered; replies with another sequence number or from a
  sender other than the kernel (pid 0) are rejected. `NETLINK_CAP_ACK`
  and `NETLINK_EXT_ACK` give short acks with the kernel's error text.
  Dumps are bounded (`MaxReplyBytes`) and report `NLM_F_DUMP_INTR`.
  `Listener` subscribes to multicast groups (for M2).
- `internal/abi`: encodes `RTM_GETROUTE` (dump, longest match, exact
  prefix), `RTM_NEWROUTE` and `RTM_DELROUTE`; decodes routes strictly
  (family, prefix length, host bits, bounded multipath).
- `route`: validation before anything is sent, guards, the read-back,
  link-local zones, error mapping. Changes are serialized per client.

## Kernel facts (14.5 and 15.1)

- **Tables.** `RTM_GETROUTE` and `RTM_DELROUTE` take the table only from
  `RTA_TABLE` (else FIB 0); `RTM_NEWROUTE` falls back to `rtm_table`. The
  library always sends `RTA_TABLE`. A dump with `RT_TABLE_UNSPEC` passes
  that value on instead of each table, so tables are dumped one at a
  time. `net.fibs` is per VNET and can grow at run time.
- **Get.** Without `RTM_F_PREFIX` the kernel returns the longest match;
  with it and `rtm_dst_len`, the exact prefix. Missing: `ESRCH`. For a
  multipath route both return only the one path chosen for flow id 0
  (`nhop_select_func` in `handle_rtm_getroute`), so when the kernel can
  hold multipath groups `Get` reads the whole entry from a dump of its
  table. A group made while `net.route.multipath` was on and still there
  after it was turned off is not seen whole.
- **New.** `NLM_F_CREATE|NLM_F_EXCL`: `EEXIST` if present.
  `NLM_F_REPLACE` without create: `ESRCH` if absent, an atomic change
  otherwise; `EEXIST` for a pinned route. `NLM_F_CREATE|NLM_F_APPEND`
  (what route(8) sends) adds a path to a multipath group, which the
  library never does in M1.
- **Delete** with a gateway or interface removes the matching path only;
  pinned routes need `RTF_PINNED` as force, which the library never sends.
- **Link-local.** The kernel clears the zone of `RTA_DST` and
  `RTA_GATEWAY`; `RTA_OIF` gives it. A link-local gateway without an
  interface is `EINVAL`.
- **Blackhole and reject** routes point at the loopback interface with
  gateway 127.0.0.1 or ::1 (`nhop_set_blackhole`).
- **IPv4 via IPv6** uses `RTA_VIA` and needs `net.route.ipv6_nexthop=1`.
- **Events** are dropped silently when the socket's receive buffer is
  full (`nl_send`), so a listener cannot detect loss: M2 reconciles with
  dumps.
