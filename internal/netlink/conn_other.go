//go:build !freebsd

package netlink

import (
	"context"
	"errors"
)

// ErrUnsupported: netlink is only available on FreeBSD here.
var ErrUnsupported = errors.New("netlink: not supported on this platform")

// Conn is unavailable outside FreeBSD.
type Conn struct{}

// Dial fails outside FreeBSD.
func Dial(proto int) (*Conn, error) { return nil, ErrUnsupported }

// Close does nothing.
func (c *Conn) Close() error { return nil }

// Execute fails outside FreeBSD.
func (c *Conn) Execute(ctx context.Context, m Message) ([]Message, error) {
	return nil, ErrUnsupported
}

// Dump fails outside FreeBSD.
func (c *Conn) Dump(ctx context.Context, m Message) ([]Message, error) {
	return nil, ErrUnsupported
}

// Listener is unavailable outside FreeBSD.
type Listener struct{}

// Listen fails outside FreeBSD.
func Listen(proto int, rcvbuf int, groups ...uint32) (*Listener, error) {
	return nil, ErrUnsupported
}

// Receive fails outside FreeBSD.
func (l *Listener) Receive(ctx context.Context) ([]Message, error) { return nil, ErrUnsupported }

// Close does nothing.
func (l *Listener) Close() error { return nil }
