# Changelog

All notable changes to this project are documented here. The format is
based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
the project follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- rtnetlink transport: sequence-checked requests and dumps, sender check,
  bounded replies, `NLM_F_DUMP_INTR`, multicast listener.
- Route codec for `RTM_NEWROUTE`/`DELROUTE`/`GETROUTE`, including
  multipath, `RTA_VIA` and metrics; fuzzed.
- `Client`: `Available`, `FIBCount`, `List`, `Lookup`, `Get`, `Add`,
  `Change`, `Delete`, `Ensure` with read-back, default-route, pinned and
  foreign-route guards, link-local zones, blackhole/reject, IPv4 via
  IPv6.
- `routectl` (changes only with `--apply`).
- ABI probe and live tests in a VNET jail with two FIBs.
