# Changelog

All notable changes to this project are documented here. The format is
based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
the project follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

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

[Unreleased]: https://github.com/zombocoder/go-freebsd-route/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/zombocoder/go-freebsd-route/releases/tag/v0.1.0
