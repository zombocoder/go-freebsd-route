package route

import (
	"errors"
	"testing"
)

func actions(p Plan) []string {
	var out []string
	for _, op := range p.Operations {
		out = append(out, string(op.Action)+" "+op.Key.String())
	}
	return out
}

func TestPlanApply(t *testing.T) {
	c, k := setup(t)
	for _, r := range []Route{via(1, "10.30.0.0/16", "192.0.2.2"), via(1, "10.31.0.0/16", "192.0.2.2"), via(1, "10.40.0.0/16", "192.0.2.2"), via(1, "10.99.0.0/16", "192.0.2.2")} {
		if _, err := c.Add(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	d := Desired{
		Routes: []Route{
			via(1, "10.20.0.0/16", "192.0.2.3"), // add
			via(1, "10.30.0.0/16", "192.0.2.3"), // replace
			via(1, "10.31.0.0/16", "192.0.2.2"), // unchanged
		},
		// 10.40 is deleted, 10.41 is absent; 10.99 is not managed.
		Managed: []Key{{FIB: 1, Destination: pfx("10.40.0.0/16")}, {FIB: 1, Destination: pfx("10.41.0.0/16")}, {FIB: 1, Destination: pfx("10.30.0.0/16")}},
	}
	w := k.writes
	pl, err := c.Plan(ctx, d, PlanOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if k.writes != w {
		t.Error("Plan wrote")
	}
	want := []string{"add fib 1 10.20.0.0/16", "replace fib 1 10.30.0.0/16", "delete fib 1 10.40.0.0/16"}
	if got := actions(pl); len(got) != 3 || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] {
		t.Fatalf("plan %v", got)
	}
	if len(pl.Unchanged) != 2 {
		t.Errorf("unchanged %v", pl.Unchanged)
	}
	res, err := c.Apply(ctx, pl)
	if err != nil || len(res.Applied) != 3 || res.Failed != nil {
		t.Fatalf("apply: %+v %v", res, err)
	}
	if res.Applied[0].After == nil || res.Applied[2].After != nil {
		t.Errorf("after: %+v", res.Applied)
	}
	if _, err := c.Get(ctx, Key{FIB: 1, Destination: pfx("10.99.0.0/16")}); err != nil {
		t.Errorf("unmanaged route: %v", err)
	}
	// Planning again finds nothing to do.
	if pl, _ := c.Plan(ctx, d, PlanOptions{}); len(pl.Operations) != 0 {
		t.Errorf("second plan %v", actions(pl))
	}
}

func TestApplyStale(t *testing.T) {
	c, _ := setup(t)
	if _, err := c.Add(ctx, via(1, "10.30.0.0/16", "192.0.2.2")); err != nil {
		t.Fatal(err)
	}
	d := Desired{Routes: []Route{via(1, "10.20.0.0/16", "192.0.2.3"), via(1, "10.30.0.0/16", "192.0.2.3"), via(1, "10.32.0.0/16", "192.0.2.3")}}
	pl, err := c.Plan(ctx, d, PlanOptions{})
	if err != nil {
		t.Fatal(err)
	}
	// Someone changes 10.30 after the plan.
	cur, _ := c.Get(ctx, Key{FIB: 1, Destination: pfx("10.30.0.0/16")})
	if _, err := c.Change(ctx, cur, via(1, "10.30.0.0/16", "192.0.2.4"), WriteOptions{}); err != nil {
		t.Fatal(err)
	}
	res, err := c.Apply(ctx, pl)
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("apply: %v", err)
	}
	if len(res.Applied) != 1 || res.Applied[0].Key.Destination.String() != "10.20.0.0/16" ||
		res.Failed == nil || res.Failed.Key.Destination.String() != "10.30.0.0/16" ||
		len(res.Skipped) != 1 || res.Skipped[0].Key.Destination.String() != "10.32.0.0/16" {
		t.Fatalf("partial: %+v", res)
	}
	if g, _ := c.Get(ctx, Key{FIB: 1, Destination: pfx("10.30.0.0/16")}); g.NextHops[0].Gateway != adr("192.0.2.4") {
		t.Errorf("the other writer's route was overwritten: %+v", g)
	}
	// A route added after the plan blocks the plan's add.
	pl, _ = c.Plan(ctx, Desired{Routes: []Route{via(1, "10.33.0.0/16", "192.0.2.3")}}, PlanOptions{})
	c.Add(ctx, via(1, "10.33.0.0/16", "192.0.2.5"))
	if _, err := c.Apply(ctx, pl); !errors.Is(err, ErrConflict) {
		t.Errorf("add over a new route: %v", err)
	}
}

func TestPlanGuards(t *testing.T) {
	c, k := setup(t)
	k.tables[0] = append(k.tables[0], route4("10.40.0.0/16", 0, "192.0.2.3", 2, 186, abiRTFUpGw))
	cases := map[string]struct {
		d    Desired
		opts PlanOptions
		want error
	}{
		"duplicate":       {Desired{Routes: []Route{via(1, "10.1.0.0/16", "192.0.2.2"), via(1, "10.1.0.0/16", "192.0.2.3")}}, PlanOptions{}, ErrInvalid},
		"pinned":          {Desired{Managed: []Key{{Destination: pfx("192.0.2.0/24")}}}, PlanOptions{AllowDefault: true, ReplaceForeign: true}, ErrConflict},
		"default add":     {Desired{Routes: []Route{via(1, "0.0.0.0/0", "192.0.2.2")}}, PlanOptions{}, ErrConflict},
		"default delete":  {Desired{Managed: []Key{{Destination: pfx("0.0.0.0/0")}}}, PlanOptions{}, ErrConflict},
		"foreign replace": {Desired{Routes: []Route{via(0, "10.40.0.0/16", "192.0.2.4")}}, PlanOptions{}, ErrConflict},
		"foreign delete":  {Desired{Managed: []Key{{Destination: pfx("10.40.0.0/16")}}}, PlanOptions{}, ErrConflict},
		"invalid route":   {Desired{Routes: []Route{{Destination: pfx("10.0.0.1/8")}}}, PlanOptions{}, ErrInvalid},
	}
	for name, tc := range cases {
		if _, err := c.Plan(ctx, tc.d, tc.opts); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if pl, err := c.Plan(ctx, Desired{Managed: []Key{{Destination: pfx("10.40.0.0/16")}}}, PlanOptions{ReplaceForeign: true}); err != nil || len(pl.Operations) != 1 {
		t.Errorf("foreign allowed: %+v %v", pl, err)
	}
}
