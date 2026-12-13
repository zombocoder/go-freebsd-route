package route

import (
	"errors"
	"syscall"

	"github.com/zombocoder/go-freebsd-route/internal/abi"
	"github.com/zombocoder/go-freebsd-route/internal/netlink"
)

// Sentinel errors. Errors from this package match them with errors.Is;
// errors the kernel produced also match their syscall.Errno.
var (
	// ErrUnsupported: the platform or kernel lacks the feature (no
	// netlink, no table for the family, multipath writes).
	ErrUnsupported = errors.New("route: unsupported")
	// ErrNotFound: no such route, table or interface.
	ErrNotFound = errors.New("route: not found")
	// ErrPermission: the caller lacks the privilege (PRIV_NET_ROUTE).
	ErrPermission = errors.New("route: permission denied")
	// ErrInvalid: the input was rejected before or by the kernel.
	ErrInvalid = errors.New("route: invalid argument")
	// ErrConflict: the request conflicts with the system's state (the
	// route exists, differs from what the caller expected, is pinned or
	// foreign, or is a default route without AllowDefault).
	ErrConflict = errors.New("route: conflict")
	// ErrBusy: a transient kernel condition.
	ErrBusy = errors.New("route: busy")
	// ErrABI: a kernel reply did not have the expected shape.
	ErrABI = errors.New("route: unexpected kernel ABI")
	// ErrPartialApply: a change stopped after changing something; the
	// result says what.
	ErrPartialApply = errors.New("route: partially applied")
	// ErrIndeterminate: a change's outcome is unknown; read the state
	// before trying again.
	ErrIndeterminate = errors.New("route: outcome indeterminate")
	// ErrClosed: the client was closed.
	ErrClosed = errors.New("route: client closed")
)

// OpError describes a failed operation.
type OpError struct {
	Op       string // "list", "add", "delete", ...
	Resource string // the route's key
	Err      error
}

// Error formats the operation, resource and cause.
func (e *OpError) Error() string {
	s := "route: " + e.Op
	if e.Resource != "" {
		s += " " + e.Resource
	}
	return s + ": " + e.Err.Error()
}

// Unwrap returns the sentinel for the cause and the cause itself.
func (e *OpError) Unwrap() []error {
	if s := sentinelOf(e.Err); s != nil {
		return []error{s, e.Err}
	}
	return []error{e.Err}
}

func opErr(op, resource string, err error) error {
	if err == nil {
		return nil
	}
	return &OpError{Op: op, Resource: resource, Err: err}
}

// sentinelOf maps a lower-level cause to a sentinel; nil when there is
// none or err already matches it.
func sentinelOf(err error) error {
	s := mapCause(err)
	if s == nil || errors.Is(err, s) {
		return nil
	}
	return s
}

func mapCause(err error) error {
	var errno syscall.Errno
	switch {
	case errors.Is(err, netlink.ErrMalformed), errors.Is(err, abi.ErrMalformed):
		return ErrABI
	case errors.Is(err, netlink.ErrClosed):
		return ErrClosed
	case errors.Is(err, netlink.ErrInterrupted):
		return ErrBusy
	case errors.As(err, &errno):
		switch errno {
		case syscall.EPERM, syscall.EACCES:
			return ErrPermission
		case syscall.ENXIO, syscall.ENOENT, syscall.ESRCH, syscall.ENETUNREACH:
			return ErrNotFound
		case syscall.EINVAL, syscall.ERANGE, syscall.ENAMETOOLONG:
			return ErrInvalid
		case syscall.EEXIST:
			return ErrConflict
		case syscall.EBUSY, syscall.EAGAIN, syscall.ENOBUFS, syscall.ENOMEM:
			return ErrBusy
		case syscall.ENOTTY, syscall.EOPNOTSUPP, syscall.EAFNOSUPPORT, syscall.EPROTONOSUPPORT:
			return ErrUnsupported
		}
	}
	return nil
}
