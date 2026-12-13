# Contributing

Thanks for your interest in improving go-freebsd-route.

## Ground rules

- **No guessed kernel facts.** Every message, attribute, flag and rule
  this package relies on cites the kernel source
  (`sys/netlink/route/rt.c`, `route.h`, `common.h`, `sys/net/route/route_ctl.c`,
  `nhop_ctl.c`, `sys/netlink/netlink_io.c`) for each supported release,
  and is checked by the ABI probe and the live tests
  (`scripts/vnet-test.sh`).
- **Always name the table.** Every request carries `RTA_TABLE`: the
  kernel takes the table of a get or delete only from it, and never the
  process's FIB.
- **Change only what was asked.** No interface routes, no routes in other
  tables, no default route without `AllowDefault`; a change is refused
  when the table no longer holds what the caller read.
- **Bounded parsing.** Every length read from the kernel is checked
  before use; decoders are fuzzed.
- **No cgo, no shell, no `os/exec`** in library code (`TestNoExecNoCgo`);
  every exported identifier has a doc comment (`TestAllExportedHaveDocs`).

## Running the tests

```sh
make fmt-check vet test-unit test-race    # test-race: Linux/macOS only
make test-fuzz FUZZTIME=30s
make remote T=test-unit TEST_HOST=<host>  # FreeBSD: adds the read-only tests and the ABI probe
doas make test-live                       # FreeBSD as root: a disposable VNET jail
```

`test-live` runs the ABI probe, creates a VNET jail, sets `net.fibs=2`
inside it (per VNET; the host's stays as it is), moves one end of a new
epair(4) into it and runs the live tests there, comparing every change
with route(8) and netstat(1); then it removes the jail and the epair. It
configures nothing outside the jail. Use test machines only.

## Pull requests

Keep changes focused. Update `CHANGELOG.md` and, when you change what is
covered, `FEATURES.md`. CI must be green.
