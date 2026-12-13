package route

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"time"

	"github.com/zombocoder/go-freebsd-route/internal/netlink"
)

// ActionDelete removes a managed route that is no longer wanted (in
// plans; Ensure never deletes).
const ActionDelete Action = "delete"

// Desired is the inventory a caller manages. Nothing outside it is ever
// touched: other routes, even in the same tables, are left alone.
type Desired struct {
	// Routes are the routes wanted; their keys are managed.
	Routes []Route `json:"routes"`
	// Managed are further keys the caller owns: when one holds a route
	// and is not in Routes, the route is deleted.
	Managed []Key `json:"managed,omitempty"`
}

// PlanOptions permit what plans refuse by default.
type PlanOptions struct {
	// AllowDefault permits adding, replacing or deleting default routes.
	AllowDefault bool `json:"allow_default,omitempty"`
	// ReplaceForeign permits replacing or deleting a managed key's route
	// of another origin than static. Interface (pinned) routes are
	// refused even then.
	ReplaceForeign bool `json:"replace_foreign,omitempty"`
}

// Operation is one step of a plan.
type Operation struct {
	Action Action `json:"action"` // add, replace or delete
	Key    Key    `json:"key"`
	// Before is the route the plan saw (nil for add): Apply goes ahead
	// only while the table still holds exactly it.
	Before *Route `json:"before,omitempty"`
	// Route is the route wanted (nil for delete).
	Route       *Route   `json:"route,omitempty"`
	Differences []string `json:"differences,omitempty"`
}

// Plan is what Apply will do, made against the tables as they were.
type Plan struct {
	// Operations run in order: adds and replaces first (new paths are in
	// place before old ones go), then deletes; each group sorted by key.
	Operations []Operation `json:"operations"`
	Unchanged  []Key       `json:"unchanged,omitempty"`
	Options    PlanOptions `json:"options"`
	CreatedAt  time.Time   `json:"created_at"`
}

// Applied is an operation done and read back.
type Applied struct {
	Operation
	// After is the route read back; nil after a delete.
	After *Route `json:"after,omitempty"`
}

// Failure is the operation that failed.
type Failure struct {
	Operation
	Err error `json:"-"`
	// Error is Err's text, for JSON.
	Error string `json:"error"`
}

// ApplyResult says exactly what Apply changed.
type ApplyResult struct {
	Applied []Applied   `json:"applied"`
	Failed  *Failure    `json:"failed,omitempty"`
	Skipped []Operation `json:"skipped,omitempty"`
}

// Plan compares the desired routes with the tables and returns the
// operations that would make them match; it changes nothing. It refuses
// (ErrConflict) a plan that would touch an interface (pinned) route, a
// default route without AllowDefault, or a route of another origin
// without ReplaceForeign; duplicate keys are ErrInvalid.
func (c *Client) Plan(ctx context.Context, d Desired, opts PlanOptions) (Plan, error) {
	done, err := c.use()
	if err != nil {
		return Plan{}, opErr("plan", "", err)
	}
	defer done()
	p, err := c.plan(ctx, d, opts)
	if err != nil {
		return Plan{}, opErr("plan", "", err)
	}
	return p, nil
}

func (c *Client) plan(ctx context.Context, d Desired, opts PlanOptions) (Plan, error) {
	pl := Plan{Options: opts, CreatedAt: c.now()}
	wanted := map[Key]bool{}
	for _, r := range d.Routes {
		k := r.Key()
		if wanted[k] {
			return pl, fmt.Errorf("%w: %s is desired twice", ErrInvalid, k)
		}
		wanted[k] = true
		pr, ifs, err := c.prepare(ctx, r)
		if err != nil {
			return pl, fmt.Errorf("%s: %w", k, err)
		}
		cur, err := c.getExact(ctx, pr.key, pr.zone, ifs)
		switch {
		case errors.Is(err, ErrNotFound):
			if r.IsDefault() && !opts.AllowDefault {
				return pl, fmt.Errorf("%w: %s: adding a default route needs AllowDefault", ErrConflict, k)
			}
			want := pr.route
			pl.Operations = append(pl.Operations, Operation{Action: ActionAdd, Key: k, Route: &want})
		case err != nil:
			return pl, fmt.Errorf("%s: %w", k, err)
		default:
			diff := differences(pr.route, cur)
			if len(diff) == 0 {
				pl.Unchanged = append(pl.Unchanged, k)
				continue
			}
			if err := c.guard(cur, opts.AllowDefault, opts.ReplaceForeign); err != nil {
				return pl, err
			}
			want := pr.route
			pl.Operations = append(pl.Operations, Operation{Action: ActionReplace, Key: k, Before: &cur, Route: &want, Differences: diff})
		}
	}
	seen := map[Key]bool{}
	var deletes []Operation
	for _, k := range d.Managed {
		if wanted[k] || seen[k] {
			continue
		}
		seen[k] = true
		cur, err := c.get(ctx, k)
		switch {
		case errors.Is(err, ErrNotFound):
			pl.Unchanged = append(pl.Unchanged, k)
			continue
		case err != nil:
			return pl, fmt.Errorf("%s: %w", k, err)
		}
		if err := c.guard(cur, opts.AllowDefault, opts.ReplaceForeign); err != nil {
			return pl, err
		}
		deletes = append(deletes, Operation{Action: ActionDelete, Key: k, Before: &cur})
	}
	byKey := func(a, b Operation) int { return compareKeys(a.Key, b.Key) }
	slices.SortStableFunc(pl.Operations, byKey)
	slices.SortStableFunc(deletes, byKey)
	pl.Operations = append(pl.Operations, deletes...)
	slices.SortFunc(pl.Unchanged, compareKeys)
	return pl, nil
}

func compareKeys(a, b Key) int {
	if c := cmp.Compare(a.FIB, b.FIB); c != 0 {
		return c
	}
	if c := cmp.Compare(a.Destination.Addr().BitLen(), b.Destination.Addr().BitLen()); c != 0 {
		return c
	}
	if c := a.Destination.Addr().Compare(b.Destination.Addr()); c != 0 {
		return c
	}
	if c := cmp.Compare(a.Destination.Bits(), b.Destination.Bits()); c != 0 {
		return c
	}
	return cmp.Compare(a.DestinationZone, b.DestinationZone)
}

// Apply runs a plan's operations in order. Before each one it reads the
// key again and stops (ErrConflict) when the table no longer holds what
// the plan saw. It stops at the first failure: the result lists what was
// applied (read back), what failed and what was skipped. Nothing is
// rolled back; a caller that wants to undo makes a plan from the
// Applied operations' Before routes.
func (c *Client) Apply(ctx context.Context, pl Plan) (ApplyResult, error) {
	var res ApplyResult
	done, err := c.use()
	if err != nil {
		return res, opErr("apply", "", err)
	}
	defer done()
	c.mu.Lock()
	defer c.mu.Unlock()
	for i, op := range pl.Operations {
		after, err := c.applyOne(ctx, op, pl.Options)
		if err != nil {
			res.Failed = &Failure{Operation: op, Err: err, Error: err.Error()}
			res.Skipped = append(res.Skipped, pl.Operations[i+1:]...)
			return res, opErr("apply", op.Key.String(), err)
		}
		res.Applied = append(res.Applied, Applied{Operation: op, After: after})
	}
	return res, nil
}

func (c *Client) applyOne(ctx context.Context, op Operation, opts PlanOptions) (*Route, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	switch op.Action {
	case ActionAdd, ActionReplace:
		if op.Route == nil || op.Route.Key() != op.Key {
			return nil, fmt.Errorf("%w: operation without its route", ErrInvalid)
		}
		pr, ifs, err := c.prepare(ctx, *op.Route)
		if err != nil {
			return nil, err
		}
		cur, err := c.getExact(ctx, pr.key, pr.zone, ifs)
		if err := stale(op, cur, err); err != nil {
			return nil, err
		}
		flags := uint16(netlink.FlagCreate | netlink.FlagExcl)
		if op.Action == ActionReplace {
			if err := c.guard(cur, opts.AllowDefault, opts.ReplaceForeign); err != nil {
				return nil, err
			}
			flags = netlink.FlagReplace
		} else if op.Key.Destination.Bits() == 0 && !opts.AllowDefault {
			return nil, fmt.Errorf("%w: adding a default route needs AllowDefault", ErrConflict)
		}
		got, err := c.write(ctx, pr, ifs, flags)
		if err != nil {
			return nil, err
		}
		return &got, nil
	case ActionDelete:
		if op.Before == nil {
			return nil, fmt.Errorf("%w: delete without the route it removes", ErrInvalid)
		}
		cur, err := c.get(ctx, op.Key)
		if err := stale(op, cur, err); err != nil {
			return nil, err
		}
		if err := c.guard(cur, opts.AllowDefault, opts.ReplaceForeign); err != nil {
			return nil, err
		}
		return nil, c.delete(ctx, cur, WriteOptions{AllowDefault: opts.AllowDefault})
	}
	return nil, fmt.Errorf("%w: action %q", ErrInvalid, op.Action)
}

// stale compares what the table holds now with what the plan saw.
func stale(op Operation, cur Route, err error) error {
	switch {
	case errors.Is(err, ErrNotFound) && op.Before == nil:
		return nil
	case errors.Is(err, ErrNotFound):
		return fmt.Errorf("%w: %s was removed since the plan was made", ErrConflict, op.Key)
	case err != nil:
		return err
	case op.Before == nil:
		return fmt.Errorf("%w: %s was added since the plan was made", ErrConflict, op.Key)
	case !reflect.DeepEqual(*op.Before, cur):
		return fmt.Errorf("%w: %s changed since the plan was made (%v)", ErrConflict, op.Key, differences(*op.Before, cur))
	}
	return nil
}
