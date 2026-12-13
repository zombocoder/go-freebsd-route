//go:build freebsd

package netlink

import (
	"context"
	"encoding/binary"
	"fmt"
	"os"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	recvBuf = 256 << 10 // one read; the kernel never splits a message
	// DefaultMaxReplyBytes bounds all replies to one request.
	DefaultMaxReplyBytes = 256 << 20
	sockaddrNLLen        = 12 // sizeof(struct sockaddr_nl)
)

// Conn is a netlink socket for one protocol. Requests are serialized;
// each waits for its own replies (matched by sequence number and sent by
// the kernel).
type Conn struct {
	mu  sync.Mutex
	f   *os.File
	seq uint32
	buf []byte
	// MaxReplyBytes bounds the replies to one request (a dump);
	// DefaultMaxReplyBytes when zero.
	MaxReplyBytes int
}

func open(proto int) (*os.File, error) {
	fd, err := unix.Socket(AFNetlink, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, proto)
	if err != nil {
		return nil, fmt.Errorf("netlink: socket: %w", err)
	}
	for _, o := range []int{OptExtAck, OptCapAck} {
		if err := unix.SetsockoptInt(fd, SolNetlink, o, 1); err != nil {
			unix.Close(fd)
			return nil, fmt.Errorf("netlink: setsockopt %d: %w", o, err)
		}
	}
	return os.NewFile(uintptr(fd), "netlink"), nil
}

// Dial opens a netlink socket. It fails with an errno wrapped error when
// the kernel has no netlink support (EAFNOSUPPORT) or the protocol is not
// available (EPROTONOSUPPORT).
func Dial(proto int) (*Conn, error) {
	f, err := open(proto)
	if err != nil {
		return nil, err
	}
	return &Conn{f: f, seq: uint32(time.Now().UnixNano()), buf: make([]byte, recvBuf)}, nil
}

// Close closes the socket; it is safe to call more than once.
func (c *Conn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.f == nil {
		return nil
	}
	err := c.f.Close()
	c.f = nil
	return err
}

// Execute sends m with NLM_F_ACK and returns the replies before the
// kernel's acknowledgement. A kernel error is returned as *Error. The
// context bounds the wait; a request already sent may still take effect
// after a cancellation.
func (c *Conn) Execute(ctx context.Context, m Message) ([]Message, error) {
	return c.exchange(ctx, m, false)
}

// Dump sends m with NLM_F_DUMP and returns every reply up to NLMSG_DONE;
// the errno FreeBSD puts in NLMSG_DONE is returned as *Error.
func (c *Conn) Dump(ctx context.Context, m Message) ([]Message, error) {
	return c.exchange(ctx, m, true)
}

func (c *Conn) exchange(ctx context.Context, m Message, dump bool) ([]Message, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.f == nil {
		return nil, ErrClosed
	}
	c.seq++
	m.Header.Seq = c.seq
	m.Header.Flags |= FlagRequest
	if dump {
		m.Header.Flags |= FlagDump
	} else {
		m.Header.Flags |= FlagAck
	}
	b, err := m.Marshal()
	if err != nil {
		return nil, err
	}
	if d, ok := ctx.Deadline(); ok {
		c.f.SetDeadline(d)
	} else {
		c.f.SetDeadline(time.Time{})
	}
	stop := context.AfterFunc(ctx, func() { c.f.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	if _, err := c.f.Write(b); err != nil {
		return nil, ioErr(ctx, "send", err)
	}
	limit := c.MaxReplyBytes
	if limit <= 0 {
		limit = DefaultMaxReplyBytes
	}
	var out []Message
	total := 0
	for {
		n, err := recv(c.f, c.buf)
		if err != nil {
			return nil, ioErr(ctx, "receive", err)
		}
		if n == 0 {
			continue // not from the kernel
		}
		total += n
		if total > limit {
			return nil, fmt.Errorf("netlink: reply exceeds %d bytes", limit)
		}
		msgs, err := ParseMessages(c.buf[:n])
		if err != nil {
			return nil, err
		}
		done, out2, err := collect(msgs, m.Header.Seq, dump, out)
		out = out2
		if err != nil {
			return nil, err
		}
		if done {
			return out, nil
		}
	}
}

// Listener receives the kernel's multicast notifications for some
// groups. FreeBSD drops notifications silently when the socket's buffer
// is full (sys/netlink/netlink_io.c, nl_send): a gap cannot be detected
// here, so users must reconcile with periodic dumps.
type Listener struct {
	f      *os.File // set once; safe for concurrent use
	mu     sync.Mutex
	closed bool
	buf    []byte
}

// Listen opens a socket subscribed to groups (RTNLGRP_*), with a receive
// buffer of rcvbuf bytes when positive.
func Listen(proto int, rcvbuf int, groups ...uint32) (*Listener, error) {
	f, err := open(proto)
	if err != nil {
		return nil, err
	}
	rc, err := f.SyscallConn()
	if err != nil {
		f.Close()
		return nil, err
	}
	var serr error
	err = rc.Control(func(fd uintptr) {
		if rcvbuf > 0 {
			if e := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF, rcvbuf); e != nil {
				serr = fmt.Errorf("netlink: SO_RCVBUF: %w", e)
				return
			}
		}
		for _, g := range groups {
			if e := unix.SetsockoptInt(int(fd), SolNetlink, OptAddMembership, int(g)); e != nil {
				serr = fmt.Errorf("netlink: join group %d: %w", g, e)
				return
			}
		}
	})
	if err == nil {
		err = serr
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return &Listener{f: f, buf: make([]byte, recvBuf)}, nil
}

// Receive waits for the next datagram from the kernel and returns its
// messages.
func (l *Listener) Receive(ctx context.Context) ([]Message, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil, ErrClosed
	}
	if d, ok := ctx.Deadline(); ok {
		l.f.SetReadDeadline(d)
	} else {
		l.f.SetReadDeadline(time.Time{})
	}
	stop := context.AfterFunc(ctx, func() { l.f.SetReadDeadline(time.Unix(1, 0)) })
	defer stop()
	for {
		n, err := recv(l.f, l.buf)
		if err != nil {
			return nil, ioErr(ctx, "receive", err)
		}
		if n == 0 {
			continue
		}
		msgs, err := ParseMessages(l.buf[:n])
		if err != nil {
			return nil, err
		}
		out := make([]Message, len(msgs))
		for i, m := range msgs {
			out[i] = Message{Header: m.Header, Data: append([]byte(nil), m.Data...)}
		}
		return out, nil
	}
}

// Close closes the socket; it is safe to call more than once and
// unblocks a pending Receive.
func (l *Listener) Close() error {
	l.f.SetReadDeadline(time.Unix(1, 0))
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil
	}
	l.closed = true
	return l.f.Close()
}

// recv reads one datagram, refusing a truncated one. It returns 0 for a
// datagram not sent by the kernel (port id 0).
func recv(f *os.File, buf []byte) (int, error) {
	rc, err := f.SyscallConn()
	if err != nil {
		return 0, err
	}
	var n, flags int
	var pid uint32
	var rerr error
	err = rc.Read(func(fd uintptr) bool {
		n, flags, pid, rerr = recvmsg(int(fd), buf)
		return rerr != unix.EAGAIN
	})
	if err != nil {
		return 0, err
	}
	if rerr != nil {
		return 0, rerr
	}
	if flags&unix.MSG_TRUNC != 0 {
		return 0, fmt.Errorf("%w: truncated datagram", ErrMalformed)
	}
	if pid != 0 {
		return 0, nil
	}
	return n, nil
}

func ioErr(ctx context.Context, op string, err error) error {
	if ctx.Err() != nil {
		return fmt.Errorf("netlink: %s: %w", op, ctx.Err())
	}
	return fmt.Errorf("netlink: %s: %w", op, err)
}

// recvmsg reads one datagram and the sender's port id from its struct
// sockaddr_nl (x/sys/unix cannot decode one).
func recvmsg(fd int, b []byte) (n, flags int, pid uint32, err error) {
	var sa [16]byte
	iov := unix.Iovec{Base: &b[0]}
	iov.SetLen(len(b))
	msg := unix.Msghdr{Name: &sa[0], Namelen: uint32(len(sa)), Iov: &iov, Iovlen: 1}
	r, _, e := unix.Syscall(unix.SYS_RECVMSG, uintptr(fd), uintptr(unsafe.Pointer(&msg)), 0)
	if e != 0 {
		return 0, 0, 0, e
	}
	if msg.Namelen < sockaddrNLLen || sa[1] != AFNetlink {
		return 0, 0, 0, fmt.Errorf("%w: sender address of %d bytes, family %d", ErrMalformed, msg.Namelen, sa[1])
	}
	return int(r), int(msg.Flags), binary.NativeEndian.Uint32(sa[4:8]), nil
}
