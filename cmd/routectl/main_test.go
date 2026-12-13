package main

import (
	"bytes"
	"context"
	"testing"
)

func TestUsage(t *testing.T) {
	ctx := context.Background()
	cases := map[int][][]string{
		2: {
			nil,
			{"frobnicate"},
			{"lookup", "example.org"},
			{"add", "10.0.0.0/8"},
			{"add", "10.0.0.0/8", "--gateway", "gw.example.org"},
			{"add", "10.0.0.0/8", "--gateway", "192.0.2.1", "--blackhole"},
			{"add", "10.0.0.0/8", "--blackhole", "--interface", "em0"},
			{"get", "10.0.0.0/33"},
			{"list", "--family", "ipx"},
			{"list", "extra"},
			{"reconcile"},
			{"reconcile", "--file", "/nonexistent/routes.json"},
			{"monitor", "extra"},
		},
		0: {{"help"}},
	}
	for want, list := range cases {
		for _, args := range list {
			var out, errb bytes.Buffer
			if got := run(ctx, args, &out, &errb); got != want {
				t.Errorf("%v: exit %d, want %d (%s)", args, got, want, errb.String())
			}
		}
	}
}

func TestParse(t *testing.T) {
	k, err := parseDest("default", "inet6")
	if err != nil || k.Destination.String() != "::/0" {
		t.Fatal(k, err)
	}
	k, err = parseDest("fe80::/64%em0", "")
	if err != nil || k.Destination.String() != "fe80::/64" || k.DestinationZone != "em0" {
		t.Fatal(k, err)
	}
	if k, _ = parseDest("192.0.2.7", ""); k.Destination.String() != "192.0.2.7/32" {
		t.Fatal(k)
	}
	r, err := parsePath(k, opts{gateway: "fe80::1", iface: "em0", mtu: 1400})
	if err != nil || r.NextHops[0].Interface != "em0" || *r.MTU != 1400 {
		t.Fatal(r, err)
	}
	if r, _ = parsePath(k, opts{reject: true}); r.Type != "reject" || len(r.NextHops) != 0 {
		t.Fatal(r)
	}
}
