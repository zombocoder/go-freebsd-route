# go-freebsd-route Features

Requirements from the P0 specification (RTE-xx), what covers them, and
the milestone.

| Requirement | Covered by | Status |
|---|---|---|
| RTE-01 list by FIB and family; connected, static, default, kernel routes | `List`, `Route.Origin`, `Route.Flags`, `Route.Type` | M1 done: one dump per table and family (the kernel's all-tables dump is broken), compared with netstat(1) in two FIBs |
| RTE-02 longest-prefix lookup vs exact retrieval | `Lookup` (longest match), `Get` (exact prefix, `RTM_F_PREFIX`) | M1 done |
| RTE-03 add/delete/change/ensure with verified postconditions | `Add` (create-exclusive), `Change` (atomic replace, old must match), `Delete` (exact match), `Ensure` (dry run), read-back | M1 done |
| RTE-04 direct, IPv4/IPv6 gateway, IPv6 zone, reject/blackhole, default | `NextHop`, `Route.DestinationZone`, `TypeBlackhole`, `TypeReject`, `AllowDefault`; IPv4 via IPv6 | M1 done, each compared with route(8) |
| RTE-05 FIB count, 0-based validation, never the process FIB | `FIBCount`, `Capabilities.FIBs`; every request carries `RTA_TABLE` | M1 done |
| RTE-06 multipath with next-hop identity and weights; fail closed | read: `Route.NextHops` with weights; writes: `ErrUnsupported` | M1: read and refuse; writes in M2 |
| RTE-07 route/address/link events; overflow and resync | `internal/netlink.Listener` (groups) | M2: FreeBSD drops notifications silently on overflow, so events are reconciled with periodic dumps |
| RTE-08 plans for explicitly managed inventory only | `Ensure` per route | M2 |
| RTE-09 apply plans with preconditions and read-back; partial outcomes | `Change`/`Delete` preconditions, `ErrIndeterminate` | M1 for single routes; plans in M2 |
| RTE-10 concurrency, cancellation, renames, bounded dumps | changes serialized per client, sequence-checked replies, sender checked, reply size bounded, `NLM_F_DUMP_INTR` → `ErrBusy`, fuzzed decoders | M1 done; rename races in M2 |

## Milestones

- **M1 (done):** rtnetlink transport (`internal/netlink`), route codec
  (`internal/abi`), list/lookup/get, add/change/delete/ensure with
  read-back and guards, `routectl`, ABI probe, and live tests in a VNET
  jail with two FIBs compared with route(8) and netstat(1) on 14.5 and
  15.1.
- **M2:** events with reconciliation and resync, plan/apply for a managed
  inventory, multipath writes, interface rename handling, a 10k-route
  benchmark.
