## What and why

<!-- What does this change do, and what problem does it solve? Link issues with "Fixes #123". -->

## How it was tested

<!-- CI runs the unit and golden tests with -race on Linux and macOS and the native capture test in FreeBSD 14.x and 15.x VMs. If a golden plan changed, explain why the new plan is right. -->

## Checklist

- [ ] New behavior is covered by tests (a failing test first, then the fix)
- [ ] A rule marked `verified` cites the kernel handler and releases it was checked against; otherwise it stays `unverified` (recommend only)
- [ ] New assumptions are recorded as `Assumption`s with a reason; nothing unknown is treated as known
- [ ] Golden plans changed only on purpose (`go test -run TestGolden -update`)
- [ ] No cgo, no `os/exec`, no shell in library code (`TestNoExecNoCgo`)
- [ ] Every exported identifier has a doc comment (`TestAllExportedHaveDocs`)
- [ ] Calculate stays pure: no system access, same input gives the same plan ID
- [ ] Public API changes are documented (doc comments, README, examples) and listed in `CHANGELOG.md`; support changes update `FEATURES.md` and `docs/compatibility.md`
- [ ] `gofmt -l .` prints nothing
