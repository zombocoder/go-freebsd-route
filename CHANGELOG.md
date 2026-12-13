# Changelog

All notable changes to this project are documented here. The format is
based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
the project follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.2.0] - 2026-12-13

Milestone 2: events, plans and multipath writes. Supports FreeBSD 14.5
and 15.1 over rtnetlink (other 14.x and 15.x releases are expected to
work, untested); live-tested on amd64, built for arm64. No API was
removed; multipath groups that 0.1.0 refused to change are now changed
whole.

### Added

- `Watch`: route events on a separate socket, starting with a snapshot.
  Notifications are settled by reading the route again (a multipath
  notification names one path); large batches by one dump of the
  tables they touch. Periodic reconciliation catches notifications the
  kernel dropped (FreeBSD drops them silently when a listener's buffer
  is full); a reader that falls behind gets a resync with the whole
  state. Interface renames are reported.
- `Plan` and `Apply` over an explicitly managed inventory: deterministic
  order (adds and replaces before deletes), the key read again before
  each operation, stop at the first failure with exactly what was
  applied, failed and skipped.
- Multipath writes: a group is added, replaced or deleted whole
  (`RTA_MULTIPATH`, weights 1-255), each path with a gateway.
- `routectl monitor` and `routectl reconcile --file` (changes only with
  `--apply`).
- `Origin` and `Flags` read back from JSON, so listed routes can be fed
  to `reconcile`.
- Live tests: multipath compared with netstat(1), events for netlink and
  routing-socket changes, a notification storm against a 4 KiB buffer,
  stale plans, concurrent writers in two FIBs, interface renames, and a
  10k-route dump benchmark.

### Changed

- `Get` of a gateway route reads the whole entry from a dump when the
  kernel can hold multipath groups: the kernel's get answers with one
  path of a group.
- Multipath groups are no longer refused by `Change`, `Delete` and
  `Ensure`.

## [0.1.0] - 2026-12-13

First release. Supports FreeBSD 14.5 and 15.1 over rtnetlink (other
14.x and 15.x releases are expected to work, untested); live-tested on
amd64, built for arm64. Milestone 1:
single-path routes. Multipath routes are read whole and never changed.

### Added

- rtnetlink transport (`NETLINK_ROUTE`): sequence-checked requests and
  dumps, kernel sender check, bounded replies, `NLM_F_DUMP_INTR`,
  extended acks with the kernel's error text, multicast listener.
- Route codec for `RTM_NEWROUTE`/`RTM_DELROUTE`/`RTM_GETROUTE`,
  including multipath, `RTA_VIA` and metrics; strict and fuzzed.
- `Client`: `Available`, `FIBCount`, `List` (one dump per table and
  family; the kernel's all-tables dump does not work), `Lookup` (longest
  match), `Get` (exact prefix; multipath entries read whole from a dump,
  since the kernel's get selects one path).
- `Add` (create-exclusive), `Change` (atomic replace; the old route must
  still be current), `Delete` (exact match), `Ensure` (add, replace or
  nothing; dry run), each read back; `ErrIndeterminate` when a lost
  reply cannot be settled by reading again.
- Guards: interface (pinned) routes are never changed, default routes
  need `AllowDefault`, routes of another origin need `ReplaceForeign`,
  multipath groups are refused.
- Direct, IPv4/IPv6 gateway, link-local gateway and destination zones,
  blackhole, reject, IPv4 via IPv6, fixed MTU; every request names its
  FIB and the process's FIB is never used.
- `routectl`: probe, list, lookup, get, add, change, ensure, delete;
  changes only with `--apply`.
- ABI probe (`tests/abi/probe.c`) and live tests in a disposable VNET
  jail with two FIBs (`scripts/vnet-test.sh`), every change compared with
  route(8) and netstat(1); 1000 routes added, listed and deleted.

[Unreleased]: https://github.com/zombocoder/go-freebsd-route/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/zombocoder/go-freebsd-route/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/zombocoder/go-freebsd-route/releases/tag/v0.1.0
