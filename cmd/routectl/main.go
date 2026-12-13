// Command routectl reads and changes FreeBSD routing tables through
// go-freebsd-route. Changes are shown, not made, unless --apply is given.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	route "github.com/zombocoder/go-freebsd-route"
)

const usage = `usage:
  routectl probe [--json]
  routectl list [--fib N] [--family inet|inet6] [--json]
  routectl lookup ADDR [--fib N] [--json]
  routectl get DEST [--fib N] [--json]
  routectl add DEST PATH [--fib N] [--mtu N] [--apply] [--json]
  routectl change DEST PATH [--fib N] [--mtu N] [--allow-default] [--apply] [--json]
  routectl ensure DEST PATH [--fib N] [--mtu N] [--allow-default] [--replace-foreign] [--apply] [--json]
  routectl delete DEST [--fib N] [--allow-default] [--apply] [--json]
  routectl monitor [--fib N] [--family inet|inet6] [--reconcile 30s] [--json]
  routectl reconcile --file FILE|- [--allow-default] [--replace-foreign] [--apply] [--json]

FILE is JSON: {"routes": [ROUTE...], "managed": [KEY...]}; only those
keys are touched (routes in "managed" but not in "routes" are deleted).
A ROUTE is as "list --json" prints it; a KEY has fib, destination and,
for link-local prefixes, destination_zone.

A PATH is one of:
  --gateway ADDR [--interface IF]   via a gateway (a link-local one needs IF or ADDR%IF)
  --interface IF                    directly on an interface
  --blackhole | --reject            drop silently | drop with ICMP unreachable

DEST is a prefix (10.0.0.0/8, 2001:db8::/32, fe80::/64%em0) or "default"
(with --family inet6 for ::/0). Exit codes: 0 success, 1 error, 2 usage,
3 indeterminate (the change may or may not have happened: read again).
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

type opts struct {
	asJSON, apply, allowDefault, replaceForeign, blackhole, reject bool
	fib                                                            uint
	family, gateway, iface                                         string
	mtu                                                            uint
	timeout, reconcile                                             time.Duration
	file                                                           string
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		io.WriteString(stderr, usage)
		return 2
	}
	cmd, args := args[0], args[1:]
	switch cmd {
	case "-h", "--help", "help":
		io.WriteString(stdout, usage)
		return 0
	case "probe", "list", "lookup", "get", "add", "change", "ensure", "delete", "monitor", "reconcile":
	default:
		fmt.Fprintf(stderr, "routectl: unknown command %q\n%s", cmd, usage)
		return 2
	}
	var o opts
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.BoolVar(&o.asJSON, "json", false, "print JSON")
	fs.DurationVar(&o.timeout, "timeout", 30*time.Second, "time limit")
	fs.UintVar(&o.fib, "fib", 0, "routing table")
	fs.StringVar(&o.family, "family", "", "inet or inet6")
	write := cmd == "add" || cmd == "change" || cmd == "ensure" || cmd == "delete" || cmd == "reconcile"
	if write {
		fs.BoolVar(&o.apply, "apply", false, "make the change (default: show it)")
		fs.Bool("dry-run", false, "show the change (the default)")
		fs.BoolVar(&o.allowDefault, "allow-default", false, "permit changing a default route")
	}
	if cmd == "add" || cmd == "change" || cmd == "ensure" {
		fs.StringVar(&o.gateway, "gateway", "", "gateway address")
		fs.StringVar(&o.iface, "interface", "", "interface")
		fs.BoolVar(&o.blackhole, "blackhole", false, "drop silently")
		fs.BoolVar(&o.reject, "reject", false, "drop with ICMP unreachable")
		fs.UintVar(&o.mtu, "mtu", 0, "fixed MTU")
	}
	if cmd == "monitor" {
		fs.DurationVar(&o.reconcile, "reconcile", 30*time.Second, "how often to compare with a dump")
	}
	if cmd == "reconcile" {
		fs.StringVar(&o.file, "file", "", "desired routes (JSON), - for stdin")
	}
	if cmd == "ensure" || cmd == "reconcile" {
		fs.BoolVar(&o.replaceForeign, "replace-foreign", false, "permit replacing a route of another origin")
	}
	fibSet := false
	// Flags may follow positional arguments.
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return 2
		}
		args = fs.Args()
		if len(args) == 0 {
			break
		}
		pos, args = append(pos, args[0]), args[1:]
	}
	fs.Visit(func(f *flag.Flag) { fibSet = fibSet || f.Name == "fib" })
	if o.family != "" && o.family != "inet" && o.family != "inet6" {
		fmt.Fprintf(stderr, "routectl: --family %q: inet or inet6\n", o.family)
		return 2
	}

	// Parse everything before touching the system.
	var want route.Route
	var key route.Key
	var addr netip.Addr
	var desired route.Desired
	switch cmd {
	case "probe", "list", "monitor":
		if len(pos) != 0 {
			return badUsage(stderr)
		}
	case "reconcile":
		if len(pos) != 0 || o.file == "" {
			return badUsage(stderr)
		}
		d, err := readDesired(o.file)
		if err != nil {
			fmt.Fprintln(stderr, "routectl:", err)
			return 2
		}
		desired = d
	case "lookup":
		if len(pos) != 1 {
			return badUsage(stderr)
		}
		a, err := netip.ParseAddr(pos[0])
		if err != nil {
			fmt.Fprintf(stderr, "routectl: %q is not an address (names are never resolved)\n", pos[0])
			return 2
		}
		addr = a
	default:
		if len(pos) != 1 {
			return badUsage(stderr)
		}
		k, err := parseDest(pos[0], o.family)
		if err != nil {
			fmt.Fprintln(stderr, "routectl:", err)
			return 2
		}
		k.FIB = uint32(o.fib)
		key = k
		if cmd != "get" && cmd != "delete" {
			r, err := parsePath(k, o)
			if err != nil {
				fmt.Fprintln(stderr, "routectl:", err)
				return 2
			}
			want = r
		}
	}

	if cmd != "monitor" {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, o.timeout)
		defer cancel()
	}
	c, err := route.New()
	if err != nil {
		return fail(stderr, err)
	}
	defer c.Close()
	out := func(v any, text func()) int {
		if o.asJSON {
			e := json.NewEncoder(stdout)
			e.SetIndent("", "  ")
			if err := e.Encode(v); err != nil {
				return fail(stderr, err)
			}
			return 0
		}
		text()
		return 0
	}

	filter := route.Filter{}
	if fibSet {
		fib := uint32(o.fib)
		filter.FIB = &fib
	}
	switch o.family {
	case "inet":
		filter.Family = route.FamilyIPv4
	case "inet6":
		filter.Family = route.FamilyIPv6
	}

	switch cmd {
	case "monitor":
		return monitor(ctx, c, route.WatchOptions{Filter: filter, Reconcile: o.reconcile}, o.asJSON, stdout, stderr)
	case "reconcile":
		return reconcile(ctx, c, desired, o, out, stdout, stderr)
	case "probe":
		caps, err := c.Available(ctx)
		if err != nil {
			return fail(stderr, err)
		}
		code := out(caps, func() {
			fmt.Fprintf(stdout, "netlink: %v\nfibs: %d\nmultipath: %v\nipv4 via ipv6: %v\nfamilies: %v\nosreldate: %d\n",
				caps.Netlink, caps.FIBs, caps.Multipath, caps.IPv4ViaIPv6, caps.Families, caps.OSRelDate)
			if caps.Reason != "" {
				fmt.Fprintln(stdout, "reason:", caps.Reason)
			}
		})
		if code == 0 && caps.Reason != "" {
			return 1
		}
		return code
	case "list":
		rs, err := c.List(ctx, filter)
		if err != nil {
			return fail(stderr, err)
		}
		return out(rs, func() { printRoutes(stdout, rs) })
	case "lookup":
		r, err := c.Lookup(ctx, addr, uint32(o.fib))
		if err != nil {
			return fail(stderr, err)
		}
		return out(r, func() { printRoutes(stdout, []route.Route{r}) })
	case "get":
		r, err := c.Get(ctx, key)
		if err != nil {
			return fail(stderr, err)
		}
		return out(r, func() { printRoutes(stdout, []route.Route{r}) })
	case "ensure":
		res, err := c.Ensure(ctx, want, route.EnsureOptions{DryRun: !o.apply, AllowDefault: o.allowDefault, ReplaceForeign: o.replaceForeign})
		if err != nil {
			return fail(stderr, err)
		}
		return out(res, func() {
			verb := map[bool]string{true: "would", false: "did"}[res.DryRun]
			fmt.Fprintf(stdout, "%s: %s %s", res.Key, verb, res.Action)
			if len(res.Differences) > 0 {
				fmt.Fprintf(stdout, " (%s)", strings.Join(res.Differences, ", "))
			}
			fmt.Fprintln(stdout)
		})
	}

	// add, change, delete: show the change unless --apply.
	cur, err := c.Get(ctx, key)
	exists := err == nil
	if err != nil && !errors.Is(err, route.ErrNotFound) {
		return fail(stderr, err)
	}
	if !o.apply {
		plan := map[string]any{"command": cmd, "key": key, "current": nil, "apply": false}
		if exists {
			plan["current"] = cur
		}
		if cmd != "delete" {
			plan["wanted"] = want
		}
		return out(plan, func() {
			if exists {
				fmt.Fprintln(stdout, "current:")
				printRoutes(stdout, []route.Route{cur})
			} else {
				fmt.Fprintf(stdout, "current: no route %s\n", key)
			}
			fmt.Fprintf(stdout, "would %s %s; add --apply to do it\n", cmd, key)
		})
	}
	wopts := route.WriteOptions{AllowDefault: o.allowDefault}
	var res route.Route
	switch cmd {
	case "add":
		res, err = c.Add(ctx, want)
	case "change":
		if !exists {
			return fail(stderr, fmt.Errorf("%w: no route %s to change", route.ErrNotFound, key))
		}
		res, err = c.Change(ctx, cur, want, wopts)
	case "delete":
		if !exists {
			return fail(stderr, fmt.Errorf("%w: no route %s to delete", route.ErrNotFound, key))
		}
		err = c.Delete(ctx, cur, wopts)
		if err == nil {
			return out(map[string]any{"deleted": cur}, func() { fmt.Fprintf(stdout, "deleted %s\n", key) })
		}
	}
	if err != nil {
		return fail(stderr, err)
	}
	return out(res, func() { printRoutes(stdout, []route.Route{res}) })
}

// parseDest reads "default", a prefix, or a prefix with %zone.
func parseDest(s, family string) (route.Key, error) {
	if s == "default" {
		if family == "inet6" {
			return route.Key{Destination: netip.MustParsePrefix("::/0")}, nil
		}
		return route.Key{Destination: netip.MustParsePrefix("0.0.0.0/0")}, nil
	}
	var zone string
	if i := strings.IndexByte(s, '%'); i >= 0 {
		// fe80::/64%em0
		zone = s[i+1:]
		s = s[:i]
	}
	if !strings.Contains(s, "/") {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return route.Key{}, fmt.Errorf("%q is not a prefix or address (names are never resolved)", s)
		}
		return route.Key{Destination: netip.PrefixFrom(a, a.BitLen()), DestinationZone: zone}, nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return route.Key{}, fmt.Errorf("%q is not a prefix", s)
	}
	return route.Key{Destination: p, DestinationZone: zone}, nil
}

func parsePath(k route.Key, o opts) (route.Route, error) {
	r := route.Route{FIB: k.FIB, Destination: k.Destination, DestinationZone: k.DestinationZone, Type: route.TypeUnicast}
	n := 0
	for _, b := range []bool{o.gateway != "", o.blackhole, o.reject} {
		if b {
			n++
		}
	}
	if n > 1 || (n == 0 && o.iface == "") {
		return r, errors.New("give one of --gateway, --interface, --blackhole, --reject")
	}
	switch {
	case o.blackhole, o.reject:
		if o.iface != "" {
			return r, errors.New("--blackhole and --reject take no --interface")
		}
		r.Type = route.TypeBlackhole
		if o.reject {
			r.Type = route.TypeReject
		}
	default:
		nh := route.NextHop{Interface: o.iface}
		if o.gateway != "" {
			a, err := netip.ParseAddr(o.gateway)
			if err != nil {
				return r, fmt.Errorf("--gateway %q is not an address (names are never resolved)", o.gateway)
			}
			nh.Gateway = a
		}
		r.NextHops = []route.NextHop{nh}
	}
	if o.mtu != 0 {
		m := uint32(o.mtu)
		r.MTU = &m
	}
	return r, nil
}

func printRoutes(w io.Writer, rs []route.Route) {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "FIB\tDESTINATION\tGATEWAY\tFLAGS\tIFACE\tORIGIN\tMTU")
	for _, r := range rs {
		dst := r.Destination.String()
		if r.DestinationZone != "" {
			dst += "%" + r.DestinationZone
		}
		if r.Type == route.TypeBlackhole || r.Type == route.TypeReject {
			fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t\t%s\t\n", r.FIB, dst, r.Type, r.Flags, r.Origin)
			continue
		}
		mtu := ""
		if r.MTU != nil {
			mtu = fmt.Sprint(*r.MTU)
		}
		for i, nh := range r.NextHops {
			gw := "link"
			if nh.Gateway.IsValid() {
				gw = nh.Gateway.String()
			}
			if len(r.NextHops) > 1 {
				gw += fmt.Sprintf(" (weight %d)", nh.Weight)
			}
			if i == 0 {
				fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%s\t%s\n", r.FIB, dst, gw, r.Flags, nh.Interface, r.Origin, mtu)
			} else {
				fmt.Fprintf(tw, "\t\t%s\t\t%s\t\t\n", gw, nh.Interface)
			}
		}
	}
	tw.Flush()
}

func badUsage(stderr io.Writer) int {
	io.WriteString(stderr, usage)
	return 2
}

func fail(stderr io.Writer, err error) int {
	fmt.Fprintln(stderr, "routectl:", err)
	if errors.Is(err, route.ErrIndeterminate) {
		return 3
	}
	return 1
}

func readDesired(name string) (route.Desired, error) {
	var d route.Desired
	var b []byte
	var err error
	if name == "-" {
		b, err = io.ReadAll(io.LimitReader(os.Stdin, 64<<20))
	} else {
		b, err = os.ReadFile(name)
	}
	if err != nil {
		return d, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil {
		return d, fmt.Errorf("%s: %w", name, err)
	}
	return d, nil
}

func monitor(ctx context.Context, c *route.Client, wo route.WatchOptions, asJSON bool, stdout, stderr io.Writer) int {
	ch, err := c.Watch(ctx, wo)
	if err != nil {
		return fail(stderr, err)
	}
	enc := json.NewEncoder(stdout)
	for ev := range ch {
		if asJSON {
			if err := enc.Encode(ev); err != nil {
				return fail(stderr, err)
			}
			continue
		}
		ts := ev.ObservedAt.Format(time.RFC3339Nano)
		switch ev.Kind {
		case route.EventResync:
			fmt.Fprintf(stdout, "%s resync (%s): %d routes\n", ts, ev.Reason, len(ev.Snapshot))
		case route.EventError:
			fmt.Fprintf(stdout, "%s error: %s\n", ts, ev.Reason)
		default:
			r := ev.Route
			if r == nil {
				r = ev.Before
			}
			extra := ""
			if ev.Reconciled {
				extra = " [reconciled: " + ev.Reason + "]"
			}
			fmt.Fprintf(stdout, "%s %s %s %s%s\n", ts, ev.Kind, ev.Key, pathString(*r), extra)
		}
	}
	if ctx.Err() != nil {
		return 0
	}
	return 1
}

func pathString(r route.Route) string {
	if r.Type != route.TypeUnicast {
		return string(r.Type)
	}
	var parts []string
	for _, nh := range r.NextHops {
		gw := "link"
		if nh.Gateway.IsValid() {
			gw = nh.Gateway.String()
		}
		parts = append(parts, gw+" "+nh.Interface)
	}
	return strings.Join(parts, ", ")
}

func reconcile(ctx context.Context, c *route.Client, d route.Desired, o opts, out func(any, func()) int, stdout, stderr io.Writer) int {
	popts := route.PlanOptions{AllowDefault: o.allowDefault, ReplaceForeign: o.replaceForeign}
	pl, err := c.Plan(ctx, d, popts)
	if err != nil {
		return fail(stderr, err)
	}
	printPlan := func() {
		for _, op := range pl.Operations {
			fmt.Fprintf(stdout, "%-8s %s", op.Action, op.Key)
			if op.Route != nil {
				fmt.Fprintf(stdout, " -> %s", pathString(*op.Route))
			}
			if len(op.Differences) > 0 {
				fmt.Fprintf(stdout, " (%s)", strings.Join(op.Differences, ", "))
			}
			fmt.Fprintln(stdout)
		}
		fmt.Fprintf(stdout, "%d to change, %d unchanged\n", len(pl.Operations), len(pl.Unchanged))
	}
	if !o.apply {
		return out(pl, func() {
			printPlan()
			if len(pl.Operations) > 0 {
				fmt.Fprintln(stdout, "add --apply to make these changes")
			}
		})
	}
	res, err := c.Apply(ctx, pl)
	code := out(res, func() {
		for _, a := range res.Applied {
			fmt.Fprintf(stdout, "done     %s %s\n", a.Action, a.Key)
		}
		if res.Failed != nil {
			fmt.Fprintf(stdout, "FAILED   %s %s: %s\n", res.Failed.Action, res.Failed.Key, res.Failed.Error)
		}
		for _, s := range res.Skipped {
			fmt.Fprintf(stdout, "skipped  %s %s\n", s.Action, s.Key)
		}
	})
	if err != nil {
		return fail(stderr, err)
	}
	return code
}
