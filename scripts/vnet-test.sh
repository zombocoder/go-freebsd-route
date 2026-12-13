#!/bin/sh
# Runs the live tests in a disposable VNET jail, then removes it. The
# jail has its own routing tables: net.fibs=2 is set inside it (net.fibs
# is per VNET and can only grow), and one end of a new epair(4) with
# 192.0.2.1/24 and 2001:db8::1/64. Nothing outside the jail is
# configured; the host's tables and net.fibs are not touched.
#
# usage (as root): [ROUTE_TEST_BIN=route.test] [ROUTE_CTL_BIN=routectl] \
#     scripts/vnet-test.sh [evidence-dir]
set -eu

[ "$(id -u)" = 0 ] || { echo "vnet-test: run as root" >&2; exit 1; }
[ "$(sysctl -n kern.features.vimage 2>/dev/null)" = 1 ] || { echo "vnet-test: kernel without VIMAGE" >&2; exit 1; }

here=$(cd "$(dirname "$0")/.." && pwd)
evidence=${1:-}
id=$$
work=$(mktemp -d /tmp/goroute.XXXXXX)
eps=
jails=
hostfibs=$(sysctl -n net.fibs net.add_addr_allfibs)

cleanup() {
	for j in $jails; do jail -r "$j" >/dev/null 2>&1 || true; done
	for e in $eps; do ifconfig "$e" destroy >/dev/null 2>&1 || true; done
	rm -rf "$work"
}
trap cleanup EXIT INT TERM

# A prebuilt test binary (ROUTE_TEST_BIN) avoids building as root.
if [ -n "${ROUTE_TEST_BIN:-}" ]; then cp "$ROUTE_TEST_BIN" "$work/route.test"; else (cd "$here" && go test -c -o "$work/route.test" .); fi
if [ -n "${ROUTE_CTL_BIN:-}" ]; then cp "$ROUTE_CTL_BIN" "$work/routectl"; else (cd "$here" && go build -o "$work/routectl" ./cmd/routectl); fi
chmod 755 "$work" "$work/route.test" "$work/routectl"

# The ABI probe: headers against the Go constants.
(cd "$here" && ROUTE_EVIDENCE_DIR="$work" "$work/route.test" -test.run '^TestABIProbe$' -test.v -test.count=1)

j=goroute$id
jail -c name=$j vnet persist path=/ host.hostname=$j
jails=$j
# Two tables, with interface routes in both (set before any address).
jexec $j sysctl -q net.fibs=2 net.add_addr_allfibs=1
jexec $j ifconfig lo0 inet 127.0.0.1/8 up
ep=$(ifconfig epair create); eps="$ep ${ep%a}b" # the b end too: the a end may be renamed
ifconfig "$ep" vnet $j
jexec $j ifconfig "$ep" inet 192.0.2.1/24 up
jexec $j ifconfig "$ep" inet6 -ifdisabled auto_linklocal
jexec $j ifconfig "$ep" inet6 2001:db8::1/64
sleep 2 # DAD

jexec $j env ROUTE_LIVE=1 ROUTE_IF="$ep" ROUTE_EVIDENCE_DIR="$work" \
	"$work/route.test" -test.run '^TestNative(ReadOnly|Live)$' -test.v -test.count=1
jexec $j env ROUTE_LIVE=1 ROUTE_IF="$ep" ROUTE_EVIDENCE_DIR="$work" \
	"$work/route.test" -test.run '^TestNativeM2$' -test.v -test.count=1
jexec -U nobody $j env ROUTE_UNPRIV=1 \
	"$work/route.test" -test.run '^TestNativeUnprivileged$' -test.v -test.count=1

# The CLI: plan by default, change only with --apply.
jexec $j "$work/routectl" probe
jexec $j "$work/routectl" add 10.55.0.0/16 --gateway 192.0.2.2 --fib 1
if jexec $j route -n get -fib 1 10.55.0.0/16 >/dev/null 2>&1; then
	echo "vnet-test: routectl add without --apply changed the table" >&2; exit 1
fi
jexec $j "$work/routectl" add 10.55.0.0/16 --gateway 192.0.2.2 --fib 1 --apply
jexec $j "$work/routectl" ensure 10.55.0.0/16 --gateway 192.0.2.3 --fib 1 --apply --json
jexec $j "$work/routectl" list --fib 1
jexec $j "$work/routectl" delete 10.55.0.0/16 --fib 1 --apply
rc=0; jexec $j "$work/routectl" get 10.55.0.0/16 --fib 1 >/dev/null 2>&1 || rc=$?
[ "$rc" = 1 ] || { echo "vnet-test: get after delete exited $rc" >&2; exit 1; }

# reconcile: a plan without --apply, then the change.
cat > "$work/routes.json" <<'JSON'
{"routes": [{"fib": 1, "destination": "10.56.0.0/16", "type": "unicast", "next_hops": [{"gateway": "192.0.2.2"}]}],
 "managed": [{"fib": 1, "destination": "10.57.0.0/16"}]}
JSON
jexec $j "$work/routectl" reconcile --file "$work/routes.json"
if jexec $j route -n get -fib 1 10.56.0.0/16 2>/dev/null | grep -q 'destination: 10.56.0.0'; then
	echo "vnet-test: reconcile without --apply changed the table" >&2; exit 1
fi
jexec $j "$work/routectl" reconcile --file "$work/routes.json" --apply
jexec $j route -n get -fib 1 10.56.0.0/16 | grep -q 'gateway: 192.0.2.2'

# monitor: an event for a change, exit 0 on SIGTERM.
jexec $j timeout --preserve-status 3 "$work/routectl" monitor --fib 1 --json > "$work/monitor.out" &
mon=$!
sleep 1
jexec $j route -q delete -fib 1 -net 10.56.0.0/16
rc=0; wait $mon || rc=$?
[ "$rc" = 0 ] || { echo "vnet-test: monitor exited $rc" >&2; exit 1; }
grep -q '"kind":"removed"' "$work/monitor.out" || { echo "vnet-test: monitor saw no removal" >&2; cat "$work/monitor.out" >&2; exit 1; }

[ "$(sysctl -n net.fibs net.add_addr_allfibs)" = "$hostfibs" ] || { echo "vnet-test: host net.fibs or net.add_addr_allfibs changed" >&2; exit 1; }

if [ -n "$evidence" ]; then
	mkdir -p "$evidence"
	cp "$work/abi.json" "$work/live.json" "$work/m2.json" "$evidence/"
fi
echo "vnet-test: PASS"
