# Compatibility

| Release | Status | Evidence |
|---|---|---|
| FreeBSD 15.1 amd64 | live-tested in CI and on a test host (15.1-RELEASE-p8) | `tests/results/15.1/amd64/` |
| FreeBSD 14.5 amd64 | live-tested in CI | `tests/results/14.5/amd64/` |
| arm64 | built and vetted | — |
| 14.0–14.4, 15.0 | expected to work (same netlink route code) | none |
| 13.x | refused (`Capabilities.Reason`) | — |

The ABI probe (`tests/abi/probe.c`) compares every constant, size and
offset the Go code uses with the installed headers: `nlmsghdr`, `rtmsg`,
`rtnexthop`, `sockaddr_nl`, `NL_RTM_*`, `NL_RTA_*`, `RTN_*`, `RTPROT_*`,
`RTF_*`, `NLM_F_*`, multicast groups.

Differences between the releases that matter here:

- 15.1 adds `RTA_EXPIRES` in dumps (expiring routes); the codec reads it
  when present.
- Both send `RTA_WEIGHT` only for weights other than 1, and
  `RTA_METRICS` only for a fixed MTU.
