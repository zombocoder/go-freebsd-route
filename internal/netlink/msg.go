// Package netlink is a minimal FreeBSD netlink(4) client: message and
// attribute codecs (pure, testable anywhere) and, on FreeBSD, a socket
// that sends one request and collects its replies.
//
// It covers what go-freebsd-route needs: request/ack and dump exchanges
// on NETLINK_ROUTE, multicast group subscriptions for events, and bounded
// parsing. Every length read from the kernel is checked before use, and
// only messages from the kernel (port 0) are accepted.
package netlink

import (
	"encoding/binary"
	"errors"
	"fmt"
	"syscall"
)

// Protocols and constants from sys/netlink/netlink.h and
// sys/sys/socket.h (identical in FreeBSD 14.5 and 15.1).
const (
	AFNetlink = 38 // AF_NETLINK

	ProtoRoute = 0 // NETLINK_ROUTE

	SolNetlink       = 270 // SOL_NETLINK
	OptCapAck        = 10  // NETLINK_CAP_ACK
	OptExtAck        = 11  // NETLINK_EXT_ACK
	OptAddMembership = 1   // NETLINK_ADD_MEMBERSHIP

	FlagRequest  = 0x01  // NLM_F_REQUEST
	FlagMulti    = 0x02  // NLM_F_MULTI
	FlagAck      = 0x04  // NLM_F_ACK
	FlagDump     = 0x300 // NLM_F_ROOT | NLM_F_MATCH
	FlagReplace  = 0x100 // NLM_F_REPLACE (new requests)
	FlagExcl     = 0x200 // NLM_F_EXCL (new requests)
	FlagCreate   = 0x400 // NLM_F_CREATE
	FlagAppend   = 0x800 // NLM_F_APPEND (new requests)
	FlagDumpIntr = 0x10  // NLM_F_DUMP_INTR
	FlagAckTLVs  = 0x200 // NLM_F_ACK_TLVS, on NLMSG_ERROR

	TypeNoop  = 0x1 // NLMSG_NOOP
	TypeError = 0x2 // NLMSG_ERROR
	TypeDone  = 0x3 // NLMSG_DONE

	AttrNested    = 1 << 15 // NLA_F_NESTED
	AttrByteOrder = 1 << 14 // NLA_F_NET_BYTEORDER
	attrTypeMask  = ^uint16(AttrNested | AttrByteOrder)

	errAttrMsg = 1 // NLMSGERR_ATTR_MSG

	HeaderLen = 16 // sizeof(struct nlmsghdr)
	attrHdr   = 4  // sizeof(struct nlattr)
)

// MaxMessageLen bounds one message this package builds or accepts.
const MaxMessageLen = 1 << 20

// maxReplies bounds the messages collected for one request.
const maxReplies = 4 << 20

// Header is struct nlmsghdr.
type Header struct {
	Len   uint32
	Type  uint16
	Flags uint16
	Seq   uint32
	PID   uint32
}

// Message is one netlink message: its header and the payload after it.
type Message struct {
	Header Header
	Data   []byte
}

// Align rounds n up to the 4-byte netlink alignment.
func Align(n int) int { return (n + 3) &^ 3 }

// Marshal encodes the message, setting Header.Len.
func (m Message) Marshal() ([]byte, error) {
	n := HeaderLen + len(m.Data)
	if n > MaxMessageLen {
		return nil, fmt.Errorf("netlink: message of %d bytes", n)
	}
	b := make([]byte, Align(n))
	binary.NativeEndian.PutUint32(b[0:], uint32(n))
	binary.NativeEndian.PutUint16(b[4:], m.Header.Type)
	binary.NativeEndian.PutUint16(b[6:], m.Header.Flags)
	binary.NativeEndian.PutUint32(b[8:], m.Header.Seq)
	binary.NativeEndian.PutUint32(b[12:], m.Header.PID)
	copy(b[HeaderLen:], m.Data)
	return b, nil
}

// ErrClosed is returned after Close.
var ErrClosed = errors.New("netlink: connection closed")

// ErrInterrupted: the kernel marked a dump inconsistent
// (NLM_F_DUMP_INTR); repeat it.
var ErrInterrupted = errors.New("netlink: dump interrupted by a change")

// ErrMalformed reports a kernel reply that does not have netlink shape.
var ErrMalformed = errors.New("netlink: malformed message")

// ParseMessages splits a buffer read from a netlink socket into
// messages. The returned payloads alias b.
func ParseMessages(b []byte) ([]Message, error) {
	var out []Message
	for len(b) > 0 {
		if len(b) < HeaderLen {
			return nil, fmt.Errorf("%w: %d trailing bytes", ErrMalformed, len(b))
		}
		h := Header{
			Len:   binary.NativeEndian.Uint32(b[0:]),
			Type:  binary.NativeEndian.Uint16(b[4:]),
			Flags: binary.NativeEndian.Uint16(b[6:]),
			Seq:   binary.NativeEndian.Uint32(b[8:]),
			PID:   binary.NativeEndian.Uint32(b[12:]),
		}
		if h.Len < HeaderLen || int64(h.Len) > int64(len(b)) {
			return nil, fmt.Errorf("%w: length %d of %d bytes", ErrMalformed, h.Len, len(b))
		}
		out = append(out, Message{Header: h, Data: b[HeaderLen:h.Len]})
		next := Align(int(h.Len))
		if next > len(b) {
			next = len(b)
		}
		b = b[next:]
	}
	return out, nil
}

// Error is an error the kernel reported in NLMSG_ERROR, with its errno
// and the extended-ack text when the kernel gave one.
type Error struct {
	Errno   syscall.Errno
	Message string
}

// Error formats the errno and the kernel's message.
func (e *Error) Error() string {
	if e.Message != "" {
		return e.Errno.Error() + ": " + e.Message
	}
	return e.Errno.Error()
}

// Unwrap returns the errno, so errors.Is(err, syscall.ENOENT) works.
func (e *Error) Unwrap() error { return e.Errno }

// parseError decodes an NLMSG_ERROR payload: a negative errno, the
// original header (capped with NETLINK_CAP_ACK, so only the header), then
// extended-ack attributes when FlagAckTLVs is set. It returns nil for an
// ack (errno 0).
func parseError(m Message) error {
	if len(m.Data) < 4+HeaderLen {
		return fmt.Errorf("%w: short NLMSG_ERROR", ErrMalformed)
	}
	code := int32(binary.NativeEndian.Uint32(m.Data))
	if code == 0 {
		return nil
	}
	// FreeBSD sends a positive errno (nlmsg_ack), Linux a negative one.
	if code > 4096 || code < -4096 {
		return fmt.Errorf("%w: errno %d", ErrMalformed, code)
	}
	e := &Error{Errno: errnoOf(code)}
	if m.Header.Flags&FlagAckTLVs != 0 {
		// The original request follows; with NETLINK_CAP_ACK it is only
		// its header.
		orig := binary.NativeEndian.Uint32(m.Data[4:])
		off := 4 + HeaderLen
		if m.Header.Flags&0x100 == 0 { // NLM_F_CAPPED not set: full request echoed
			off = 4 + Align(int(orig))
		}
		if off <= len(m.Data) {
			if attrs, err := ParseAttrs(m.Data[off:]); err == nil {
				if a, ok := Find(attrs, errAttrMsg); ok {
					e.Message = a.String()
				}
			}
		}
	}
	return e
}

// Attr is one netlink attribute.
type Attr struct {
	Type   uint16 // without the nested and byte-order flags
	Nested bool
	Data   []byte
}

// ParseAttrs splits an attribute stream. The returned data alias b.
func ParseAttrs(b []byte) ([]Attr, error) {
	var out []Attr
	for len(b) > 0 {
		if len(b) < attrHdr {
			return nil, fmt.Errorf("%w: %d trailing attribute bytes", ErrMalformed, len(b))
		}
		n := int(binary.NativeEndian.Uint16(b))
		t := binary.NativeEndian.Uint16(b[2:])
		if n < attrHdr || n > len(b) {
			return nil, fmt.Errorf("%w: attribute length %d of %d bytes", ErrMalformed, n, len(b))
		}
		out = append(out, Attr{Type: t & attrTypeMask, Nested: t&AttrNested != 0, Data: b[attrHdr:n]})
		next := Align(n)
		if next > len(b) {
			next = len(b)
		}
		b = b[next:]
	}
	return out, nil
}

// Find returns the first attribute of a type.
func Find(attrs []Attr, t uint16) (Attr, bool) {
	for _, a := range attrs {
		if a.Type == t {
			return a, true
		}
	}
	return Attr{}, false
}

// Uint8, Uint16 and Uint32 decode fixed-size attributes, failing on any
// other length.
func (a Attr) Uint8() (uint8, error) {
	if len(a.Data) != 1 {
		return 0, a.sizeErr(1)
	}
	return a.Data[0], nil
}

// Uint16 decodes a native-endian u16.
func (a Attr) Uint16() (uint16, error) {
	if len(a.Data) != 2 {
		return 0, a.sizeErr(2)
	}
	return binary.NativeEndian.Uint16(a.Data), nil
}

// Uint32 decodes a native-endian u32.
func (a Attr) Uint32() (uint32, error) {
	if len(a.Data) != 4 {
		return 0, a.sizeErr(4)
	}
	return binary.NativeEndian.Uint32(a.Data), nil
}

// Int32 decodes a native-endian s32.
func (a Attr) Int32() (int32, error) {
	v, err := a.Uint32()
	return int32(v), err
}

// String decodes a string attribute up to its first NUL.
func (a Attr) String() string {
	for i, c := range a.Data {
		if c == 0 {
			return string(a.Data[:i])
		}
	}
	return string(a.Data)
}

func (a Attr) sizeErr(want int) error {
	return fmt.Errorf("%w: attribute %d has %d bytes, want %d", ErrMalformed, a.Type, len(a.Data), want)
}

// Builder appends attributes to a payload.
type Builder struct {
	b       []byte
	nesting []int
}

// NewBuilder starts a payload with a fixed header (for example a
// rtmsg or ifaddrmsg), padded to alignment.
func NewBuilder(fixed []byte) *Builder {
	b := make([]byte, Align(len(fixed)))
	copy(b, fixed)
	return &Builder{b: b}
}

// Bytes returns the payload; open nests are an error.
func (b *Builder) Bytes() ([]byte, error) {
	if len(b.nesting) != 0 {
		return nil, errors.New("netlink: unterminated nested attribute")
	}
	return b.b, nil
}

// Add appends an attribute.
func (b *Builder) Add(t uint16, data []byte) {
	n := attrHdr + len(data)
	start := len(b.b)
	b.b = append(b.b, make([]byte, Align(n))...)
	binary.NativeEndian.PutUint16(b.b[start:], uint16(n))
	binary.NativeEndian.PutUint16(b.b[start+2:], t)
	copy(b.b[start+attrHdr:], data)
}

// AddUint8, AddUint16, AddUint32 and AddString append typed attributes.
func (b *Builder) AddUint8(t uint16, v uint8) { b.Add(t, []byte{v}) }

// AddUint16 appends a native-endian u16.
func (b *Builder) AddUint16(t uint16, v uint16) {
	var d [2]byte
	binary.NativeEndian.PutUint16(d[:], v)
	b.Add(t, d[:])
}

// AddUint32 appends a native-endian u32.
func (b *Builder) AddUint32(t uint16, v uint32) {
	var d [4]byte
	binary.NativeEndian.PutUint32(d[:], v)
	b.Add(t, d[:])
}

// AddString appends a NUL-terminated string.
func (b *Builder) AddString(t uint16, s string) { b.Add(t, append([]byte(s), 0)) }

// Begin opens a nested attribute; End closes it.
func (b *Builder) Begin(t uint16) {
	b.nesting = append(b.nesting, len(b.b))
	b.b = append(b.b, 0, 0, 0, 0)
	binary.NativeEndian.PutUint16(b.b[len(b.b)-2:], t|AttrNested)
}

// End closes the innermost nested attribute.
func (b *Builder) End() {
	start := b.nesting[len(b.nesting)-1]
	b.nesting = b.nesting[:len(b.nesting)-1]
	binary.NativeEndian.PutUint16(b.b[start:], uint16(len(b.b)-start))
}

func errnoOf(code int32) syscall.Errno {
	if code < 0 {
		return syscall.Errno(-code)
	}
	return syscall.Errno(code)
}

// ClearMessages overwrites the payloads.
func ClearMessages(msgs []Message) {
	for _, m := range msgs {
		clear(m.Data)
	}
}

// collect handles one datagram's messages for the request with sequence
// number seq. done reports the end of the exchange: the ack (or an error)
// for a request, NLMSG_DONE for a dump.
func collect(msgs []Message, seq uint32, dump bool, out []Message) (bool, []Message, error) {
	for _, r := range msgs {
		if r.Header.Seq != seq {
			continue // a late reply to an abandoned request
		}
		if dump && r.Header.Flags&FlagDumpIntr != 0 {
			return true, out, ErrInterrupted
		}
		switch r.Header.Type {
		case TypeError:
			if err := parseError(r); err != nil {
				return true, out, err
			}
			if !dump {
				return true, out, nil
			}
		case TypeDone:
			// The dump's result (positive errno on FreeBSD, see
			// _nlmsg_end_dump); it also suppresses the ack.
			if len(r.Data) >= 4 {
				if code := int32(binary.NativeEndian.Uint32(r.Data)); code != 0 {
					if code > 4096 || code < -4096 {
						return true, out, fmt.Errorf("%w: errno %d", ErrMalformed, code)
					}
					return true, out, &Error{Errno: errnoOf(code)}
				}
			}
			return true, out, nil
		case TypeNoop:
		default:
			if len(out) >= maxReplies {
				return true, out, fmt.Errorf("netlink: more than %d replies", maxReplies)
			}
			// Copy: the buffer is reused by the next read.
			out = append(out, Message{Header: r.Header, Data: append([]byte(nil), r.Data...)})
		}
	}
	return false, out, nil
}
