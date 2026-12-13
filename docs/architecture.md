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
  `Listener` subscribes to multicast groups on a socket of its own.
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
  (`nhop_select_func` in `handle_rtm_getroute`) with no sign of the
  group, so when the kernel can hold multipath groups `Get` of a gateway
  route reads the whole entry from a dump of its table (every path of a
  group has a gateway, so other routes need none). Each change reads
  its route before and after, so with multipath on a change costs two
  dumps of its table. A group made while `net.route.multipath` was on and still there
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
  full (`nl_on_transmit` only logs), so a listener cannot detect loss.
  A notification for a multipath route describes a single path.
  Renaming an interface sends `RTM_DELLINK` then `RTM_NEWLINK`.
- **Multipath writes.** `RTM_NEWROUTE` with `RTA_MULTIPATH` builds a
  group from `rtnexthop` entries (weight in `rtnh_hops`, 1-255), each
  path needing a gateway; with `NLM_F_REPLACE` it swaps the whole group.
  `RTM_DELROUTE` without a gateway removes every path.

## Watch

```
listener socket ──► reader goroutine ──► pump ──► bounded channel ──► caller
                                          │
                       command socket ◄───┘ get per key (≤ 8 keys), dump of the
                                            touched tables (more), full dump
                                            (periodic, interfaces, malformed)
```

The pump keeps the known state. A notification only marks a key; the
pump reads it again and emits the difference, so duplicate, reordered
or partial notifications do no harm. The periodic dump catches what the
kernel dropped (`Reconciled`). When the caller's channel is full, events
are dropped and, once there is room, an `EventResync` carries the whole
state.

## Plan and Apply

`Plan` reads each managed key and records what it saw in the operation.
`Apply` reads the key again just before each change and stops when it
differs (`ErrConflict`), so a plan never overwrites a change made after
it. Nothing is rolled back: the result says exactly what was applied.
