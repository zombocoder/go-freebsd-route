//go:build !freebsd

package route

import "fmt"

func newNative() (backend, error) {
	return nil, fmt.Errorf("%w: rtnetlink needs FreeBSD", ErrUnsupported)
}
