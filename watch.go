package route

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"time"

	"github.com/zombocoder/go-freebsd-route/internal/abi"
)

// EventKind says what an Event reports.
type EventKind string

// Event kinds. A reader keeps the watched tables by applying them in
// order: Resync replaces everything with Snapshot, Added and Changed set
// Key to Route, Removed deletes Key.
const (
	EventAdded   EventKind = "added"
	EventChanged EventKind = "changed"
	EventRemoved EventKind = "removed"
	// EventResync carries the whole watched state in Snapshot: first
	// when the watch starts, then after events were dropped because the
	// reader fell behind (Reason "overflow").
	EventResync EventKind = "resync"
	// EventError reports a failure; the watch goes on unless the channel
	// is closed after it.
	EventError EventKind = "error"
)

// Event is one change of the watched tables.
type Event struct {
	Kind EventKind `json:"kind"`
	// Key, Route and Before describe Added, Changed and Removed: Route
	// is the route now (nil when removed), Before what it was (nil when
	// added).
	Key    Key    `json:"key,omitzero"`
	Route  *Route `json:"route,omitempty"`
	Before *Route `json:"before,omitempty"`
	// Reconciled: found by comparing a dump with the known state, not
	// announced by the kernel. FreeBSD drops notifications silently when
	// a listener's buffer is full, so this is how a lost one shows up.
	Reconciled bool `json:"reconciled,omitempty"`
	// Reason says why a resync or reconciliation happened ("start",
	// "overflow", "interfaces", "periodic", "malformed", "unannounced"),
	// or what failed.
	Reason string `json:"reason,omitempty"`
	// Snapshot is the whole watched state (EventResync only), sorted as
	// List sorts.
	Snapshot []Route `json:"snapshot,omitempty"`
	// Seq is the notification's sequence number: the requester's for a
	// change made over netlink, 0 for other changes and reconciliation.
	Seq        uint32    `json:"seq,omitempty"`
	ObservedAt time.Time `json:"observed_at"`
	Err        error     `json:"-"`
}

// WatchOptions configure Watch.
type WatchOptions struct {
	// Filter selects the tables and families watched.
	Filter Filter
	// Reconcile is how often the watched tables are dumped and compared
	// with the known state, to catch notifications the kernel dropped.
	// Zero means 30 seconds; it cannot be turned off.
	Reconcile time.Duration
	// Buffer is how many events wait for the reader; zero means 1024.
	// When it is full, events are dropped and an EventResync follows
	// once there is room.
	Buffer int
	// SocketBuffer is the notification socket's receive buffer in bytes;
	// zero means 1 MiB.
	SocketBuffer int
}

// perKey: a batch touching at most this many keys is settled with a get
// per key; a larger one with one dump of each table it touches (with
// multipath on, a get of a gateway route is itself a dump).
const perKey = 8

// Watch reports changes of the selected tables until ctx is done; then
// it closes the socket and the channel. The first event is an
// EventResync with the current state.
//
// Notifications only say that a route changed: each one is settled by
// reading the route again (for a multipath route the kernel's
// notification describes a single path). Changes of interfaces (names)
// and malformed notifications trigger a reconciliation. A renamed
// interface changes the routes through it; a link-local prefix's key
// names its interface, so it is removed under the old name and added
// under the new one. It needs no privilege.
func (c *Client) Watch(ctx context.Context, opts WatchOptions) (<-chan Event, error) {
	done, err := c.use()
	if err != nil {
		return nil, opErr("watch", "", err)
	}
	defer done()
	w, err := c.newWatcher(ctx, opts)
	if err != nil {
		return nil, opErr("watch", "", err)
	}
	go w.run(ctx)
	return w.out, nil
}

type watcher struct {
	c        *Client
	src      eventSource
	out      chan Event
	fibs     map[uint32]bool
	fams     []uint8
	every    time.Duration
	state    map[Key]Route
	overflow bool
}

func (c *Client) newWatcher(ctx context.Context, opts WatchOptions) (*watcher, error) {
	p, err := c.ready(ctx)
	if err != nil {
		return nil, err
	}
	fams, err := familiesOf(p, opts.Filter.Family)
	if err != nil {
		return nil, err
	}
	w := &watcher{c: c, fams: fams, fibs: map[uint32]bool{}, every: opts.Reconcile, state: map[Key]Route{}}
	if opts.Filter.FIB != nil {
		if err := checkFIB(p, *opts.Filter.FIB); err != nil {
			return nil, err
		}
		w.fibs[*opts.Filter.FIB] = true
	} else {
		for i := range p.fibs {
			w.fibs[i] = true
		}
	}
	if w.every < 0 {
		return nil, fmt.Errorf("%w: reconcile interval %v", ErrInvalid, w.every)
	}
	if w.every == 0 {
		w.every = 30 * time.Second
	}
	buf := opts.Buffer
	if buf < 0 {
		return nil, fmt.Errorf("%w: buffer %d", ErrInvalid, buf)
	}
	if buf == 0 {
		buf = 1024
	}
	sock := opts.SocketBuffer
	if sock == 0 {
		sock = 1 << 20
	}
	groups := []uint32{abi.GroupLink}
	for _, f := range fams {
		if f == abi.AFInet {
			groups = append(groups, abi.GroupIPv4Route)
		} else {
			groups = append(groups, abi.GroupIPv6Route)
		}
	}
	// Listen first, then dump: a change during the dump is announced
	// afterwards and settled against the dump.
	if w.src, err = c.b.listen(groups, sock); err != nil {
		return nil, err
	}
	snap, err := w.dump(ctx)
	if err != nil {
		w.src.close()
		return nil, err
	}
	for _, r := range snap {
		w.state[r.Key()] = r
	}
	w.out = make(chan Event, buf)
	w.out <- Event{Kind: EventResync, Reason: "start", Snapshot: snap, ObservedAt: c.now()}
	return w, nil
}

// dump lists the watched tables.
func (w *watcher) dump(ctx context.Context) ([]Route, error) {
	done, err := w.c.use()
	if err != nil {
		return nil, err
	}
	defer done()
	ifs, err := w.c.b.interfaces()
	if err != nil {
		return nil, err
	}
	var out []Route
	for fib := range w.fibs {
		for _, fam := range w.fams {
			rs, err := w.c.b.dump(ctx, fam, fib)
			if err != nil {
				return nil, err
			}
			for _, r := range rs {
				out = append(out, fromABI(r, ifs))
			}
		}
	}
	sortRoutes(out)
	return out, nil
}

type noteBatch struct {
	notes []notification
	err   error
}

func (w *watcher) run(ctx context.Context) {
	defer close(w.out)
	notes := make(chan noteBatch, 16)
	rctx, cancel := context.WithCancel(ctx)
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		for {
			ns, err := w.src.receive(rctx)
			select {
			case notes <- noteBatch{ns, err}:
			case <-rctx.Done():
				return
			}
			if err != nil {
				return
			}
		}
	}()
	defer func() {
		cancel()
		w.src.close()
		<-readerDone
	}()
	tick := time.NewTicker(w.every)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case b := <-notes:
			if b.err != nil {
				if ctx.Err() == nil {
					w.send(ctx, Event{Kind: EventError, Reason: "notification socket: " + b.err.Error(), Err: b.err, ObservedAt: w.c.now()})
				}
				return
			}
			// Coalesce what is already waiting.
			batch := b.notes
			var pending error
		more:
			for range 64 {
				select {
				case b2 := <-notes:
					batch = append(batch, b2.notes...)
					if b2.err != nil {
						pending = b2.err
						break more
					}
				default:
					break more
				}
			}
			if !w.handle(ctx, batch) {
				return
			}
			if pending != nil {
				if ctx.Err() == nil {
					w.send(ctx, Event{Kind: EventError, Reason: "notification socket: " + pending.Error(), Err: pending, ObservedAt: w.c.now()})
				}
				return
			}
		case <-tick.C:
			if !w.reconcile(ctx, "periodic") {
				return
			}
		}
		if w.overflow && !w.resync(ctx) {
			return
		}
	}
}

// handle settles a batch of notifications; false ends the watch.
func (w *watcher) handle(ctx context.Context, batch []notification) bool {
	done, err := w.c.use()
	if err != nil {
		return false
	}
	ifs, err := w.c.b.interfaces()
	done()
	if err != nil {
		return w.fail(ctx, err)
	}
	dirty := map[Key]uint32{}
	var reason string
	for _, n := range batch {
		switch {
		case n.link:
			reason = "interfaces"
		case n.malformed:
			reason = "malformed"
		case w.fibs[n.route.Table] && w.watchesFamily(n.route.Family):
			dirty[fromABI(n.route, ifs).Key()] = n.seq
		}
	}
	if reason != "" {
		return w.reconcile(ctx, reason)
	}
	if len(dirty) > perKey {
		return w.settleTables(ctx, dirty)
	}
	for k, seq := range dirty {
		if !w.refresh(ctx, k, seq, ifs) {
			return false
		}
	}
	return true
}

func (w *watcher) watchesFamily(f uint8) bool {
	for _, x := range w.fams {
		if x == f {
			return true
		}
	}
	return false
}

// refresh reads one key again and reports how it changed.
func (w *watcher) refresh(ctx context.Context, k Key, seq uint32, ifs []iface) bool {
	done, err := w.c.use()
	if err != nil {
		return false
	}
	var idx uint32
	if k.DestinationZone != "" {
		if i, ok := findIface(ifs, k.DestinationZone); ok {
			idx = uint32(i.Index)
		}
	}
	cur, err := w.c.getExact(ctx, k, idx, ifs)
	done()
	switch {
	case errors.Is(err, ErrNotFound):
		w.update(k, nil, seq, "")
	case err != nil:
		return w.fail(ctx, err)
	default:
		w.update(k, &cur, seq, "")
	}
	return true
}

// settleTables dumps the tables a batch touched and compares them with
// the known state: the announced keys get ordinary events, any other
// difference found there is reported as unannounced.
func (w *watcher) settleTables(ctx context.Context, dirty map[Key]uint32) bool {
	type table struct {
		fib uint32
		fam uint8
	}
	tables := map[table]bool{}
	for k := range dirty {
		fam := uint8(abi.AFInet)
		if k.Destination.Addr().Is6() {
			fam = abi.AFInet6
		}
		tables[table{k.FIB, fam}] = true
	}
	done, err := w.c.use()
	if err != nil {
		return false
	}
	ifs, err := w.c.b.interfaces()
	if err != nil {
		done()
		return w.fail(ctx, err)
	}
	now := map[Key]Route{}
	for t := range tables {
		rs, err := w.c.b.dump(ctx, t.fam, t.fib)
		if err != nil {
			done()
			return w.fail(ctx, err)
		}
		for _, r := range rs {
			x := fromABI(r, ifs)
			now[x.Key()] = x
		}
	}
	done()
	in := func(k Key) bool {
		fam := uint8(abi.AFInet)
		if k.Destination.Addr().Is6() {
			fam = abi.AFInet6
		}
		return tables[table{k.FIB, fam}]
	}
	why := func(k Key) string {
		if _, ok := dirty[k]; ok {
			return ""
		}
		return "unannounced"
	}
	for k := range w.state {
		if _, ok := now[k]; !ok && in(k) {
			w.update(k, nil, dirty[k], why(k))
		}
	}
	keys := make([]Key, 0, len(now))
	for k := range now {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, compareKeys)
	for _, k := range keys {
		r := now[k]
		w.update(k, &r, dirty[k], why(k))
	}
	return true
}

// update records the route now at k and emits what changed.
func (w *watcher) update(k Key, cur *Route, seq uint32, reason string) {
	old, had := w.state[k]
	ev := Event{Key: k, Seq: seq, Reconciled: reason != "", Reason: reason, ObservedAt: w.c.now()}
	switch {
	case cur == nil && !had:
		return
	case cur == nil:
		delete(w.state, k)
		ev.Kind, ev.Before = EventRemoved, &old
	case !had:
		w.state[k] = *cur
		ev.Kind, ev.Route = EventAdded, cur
	case reflect.DeepEqual(old, *cur):
		return
	default:
		w.state[k] = *cur
		ev.Kind, ev.Route, ev.Before = EventChanged, cur, &old
	}
	w.emit(ev)
}

// reconcile dumps the watched tables and reports every difference with
// the known state.
func (w *watcher) reconcile(ctx context.Context, reason string) bool {
	snap, err := w.dump(ctx)
	if err != nil {
		if errors.Is(err, ErrClosed) {
			return false
		}
		return w.fail(ctx, err)
	}
	now := make(map[Key]Route, len(snap))
	for _, r := range snap {
		now[r.Key()] = r
	}
	for k := range w.state {
		if _, ok := now[k]; !ok {
			w.update(k, nil, 0, reason)
		}
	}
	for _, r := range snap {
		w.update(r.Key(), &r, 0, reason)
	}
	return true
}

// resync, after dropped events, sends the whole state; it waits for the
// reader, as nothing else can be delivered before it.
func (w *watcher) resync(ctx context.Context) bool {
	snap, err := w.dump(ctx)
	if err != nil {
		return w.fail(ctx, err)
	}
	w.state = make(map[Key]Route, len(snap))
	for _, r := range snap {
		w.state[r.Key()] = r
	}
	w.overflow = false
	return w.send(ctx, Event{Kind: EventResync, Reason: "overflow", Snapshot: snap, ObservedAt: w.c.now()})
}

// emit queues an event without waiting; a full queue drops it and
// marks the watch for a resync.
func (w *watcher) emit(ev Event) {
	if w.overflow {
		return
	}
	select {
	case w.out <- ev:
	default:
		w.overflow = true
	}
}

// send waits until the reader takes ev or ctx is done.
func (w *watcher) send(ctx context.Context, ev Event) bool {
	select {
	case w.out <- ev:
		return true
	case <-ctx.Done():
		return false
	}
}

// fail reports a non-fatal error; a closed client ends the watch.
func (w *watcher) fail(ctx context.Context, err error) bool {
	if errors.Is(err, ErrClosed) || ctx.Err() != nil {
		return false
	}
	w.emit(Event{Kind: EventError, Reason: err.Error(), Err: err, ObservedAt: w.c.now()})
	return true
}
