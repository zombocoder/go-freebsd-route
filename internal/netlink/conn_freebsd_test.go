//go:build freebsd

package netlink

import (
	"context"
	"errors"
	"syscall"
	"testing"
	"time"
)

// rtmsg for AF_INET (12 bytes); RTA_TABLE 0.
func routeDump() Message {
	b := NewBuilder([]byte{2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})
	b.AddUint32(15, 0)
	d, _ := b.Bytes()
	return Message{Header: Header{Type: 26}, Data: d}
}

// TestNativeExchange talks to the running kernel: read-only requests.
func TestNativeExchange(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	r, err := Dial(ProtoRoute)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	msgs, err := r.Dump(ctx, routeDump())
	if err != nil {
		t.Fatalf("route dump: %v", err)
	}
	t.Logf("%d IPv4 routes in FIB 0", len(msgs))
	// A get without RTA_DST is refused with an error, not a hang.
	if _, err := r.Execute(ctx, Message{Header: Header{Type: 26}, Data: make([]byte, 12)}); !errors.Is(err, syscall.EINVAL) {
		t.Errorf("get without dst: %v", err)
	}
	// Many exchanges in a row keep request and reply matched.
	for i := 0; i < 200; i++ {
		if _, err := r.Dump(ctx, routeDump()); err != nil {
			t.Fatal(i, err)
		}
	}
	r.Close()
	if _, err := r.Execute(ctx, Message{}); !errors.Is(err, ErrClosed) || r.Close() != nil {
		t.Error("use after close")
	}

	// A subscription receives nothing here and is unblocked by Close.
	l, err := Listen(ProtoRoute, 0, 7, 11) // RTNLGRP_IPV4_ROUTE, RTNLGRP_IPV6_ROUTE
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := l.Receive(context.Background())
		done <- err
	}()
	time.Sleep(100 * time.Millisecond)
	l.Close()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Close did not unblock Receive")
	}
	if _, err := Listen(ProtoRoute, 0, 4096); err == nil {
		t.Error("an out-of-range group was accepted")
	}
}
