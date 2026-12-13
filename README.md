# go-freebsd-route

[![CI](https://github.com/zombocoder/go-freebsd-route/actions/workflows/ci.yml/badge.svg)](https://github.com/zombocoder/go-freebsd-route/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/zombocoder/go-freebsd-route.svg)](https://pkg.go.dev/github.com/zombocoder/go-freebsd-route)
[![License](https://img.shields.io/badge/license-BSD--2--Clause-green.svg)](LICENSE)
[![Go Version](https://img.shields.io/badge/Go-%3E%3D1.25-00ADD8.svg)](https://golang.org/)

Read and change FreeBSD routing tables from Go, in any FIB: list, the
longest-prefix lookup, exact get, and add, change, delete and ensure of
static routes, each read back after it is made. Pure Go, no cgo, no
route(8): rtnetlink (`NETLINK_ROUTE`, FreeBSD 13.2 and later).

- **Every table by name.** Each request carries its FIB; the process's
  FIB is never used or changed. Tables are listed one by one (the
  kernel's "all tables" dump does not work).
- **Read back, not assumed.** A change returns the route the kernel then
  holds. A change whose reply was lost is settled by reading again, or
  reported as `ErrIndeterminate`.
- **Only what was asked.** `Add` never replaces (`EEXIST` →
  `ErrConflict`). `Change` and `Delete` act only when the table still
  holds the route the caller read. Interface routes are never changed;
  default routes need `AllowDefault`; `Ensure` replaces another origin's
  route only with `ReplaceForeign`.
- **Lookup is not get.** `Lookup` returns the route the kernel would use
  for an address; `Get` returns exactly one prefix or `ErrNotFound`.
- **Link-local done right.** `fe80::/64` exists once per interface: keys
  and gateways carry the interface as zone.

> **Status:** milestone 1 of the [plan](FEATURES.md): read and write of
> single-path routes, CLI, ABI evidence and live tests on 14.5 and 15.1.
> Multipath routes are read, not written; events and plans come in M2.

## Requirements

- FreeBSD 14.x or 15.x (amd64, arm64). Tested on 14.5 and 15.1.
- Reading works for any user; changes need root (`PRIV_NET_ROUTE`), in
  the host or a VNET jail.
- Go 1.25 or later.

## Quick start

```go
c, err := route.New()
if err != nil {
	log.Fatal(err)
}
defer c.Close()

// Which route does the kernel use for 8.8.8.8 in FIB 0?
r, err := c.Lookup(ctx, netip.MustParseAddr("8.8.8.8"), 0)

// Make FIB 1 send 10.20.0.0/16 to 192.0.2.1.
res, err := c.Ensure(ctx, route.Route{
	FIB:         1,
	Destination: netip.MustParsePrefix("10.20.0.0/16"),
	NextHops:    []route.NextHop{{Gateway: netip.MustParseAddr("192.0.2.1")}},
}, route.EnsureOptions{})
fmt.Println(res.Action) // add, replace or none

// An IPv6 route via a link-local router.
_, err = c.Add(ctx, route.Route{
	Destination: netip.MustParsePrefix("2001:db8:1::/48"),
	NextHops:    []route.NextHop{{Gateway: netip.MustParseAddr("fe80::1%vlan100")}},
})

// Drop a prefix.
_, err = c.Add(ctx, route.Route{Destination: netip.MustParsePrefix("198.51.100.0/24"), Type: route.TypeBlackhole})
```

Errors wrap sentinels for `errors.Is`: `ErrNotFound`, `ErrConflict`,
`ErrPermission`, `ErrInvalid`, `ErrUnsupported`, `ErrBusy`, `ErrABI`,
`ErrIndeterminate`, `ErrClosed`, plus the kernel's errno.

## routectl

```sh
routectl probe
routectl list --fib 1 --family inet
routectl lookup 8.8.8.8
routectl get fe80::/64%em0
routectl add 10.20.0.0/16 --gateway 192.0.2.1 --fib 1            # shows the change
routectl add 10.20.0.0/16 --gateway 192.0.2.1 --fib 1 --apply    # makes it
routectl ensure default --gateway 192.0.2.1 --allow-default --apply --json
routectl delete 10.20.0.0/16 --fib 1 --apply
```

Changes are shown, not made, without `--apply`. Exit codes: 0 success,
1 error, 2 usage, 3 indeterminate.

## Documentation

- [docs/architecture.md](docs/architecture.md): layers and kernel facts.
- [docs/compatibility.md](docs/compatibility.md): releases and kernel
  behaviour this package relies on.
- [docs/security.md](docs/security.md): threat model.

## License

BSD 2-Clause, see [LICENSE](LICENSE).
