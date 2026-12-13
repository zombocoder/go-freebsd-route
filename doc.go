// Package route reads and changes FreeBSD routing tables (FIBs) over
// rtnetlink (NETLINK_ROUTE), in pure Go.
//
// Every request names its table: the process's own FIB (setfib(2)) is
// never used or changed. Reads (List, Lookup, Get) need no privilege.
// Changes (Add, Change, Delete, Ensure) need PRIV_NET_ROUTE, are read
// back after they are made, and refuse what they were not asked to
// touch: interface (pinned) routes always, default routes without
// AllowDefault, routes of another origin without ReplaceForeign, and
// routes that changed since the caller read them.
//
// A change whose acknowledgement is lost (a timeout, a cancelled
// context) is settled by reading the table again; when that cannot tell
// whether it happened, the error wraps ErrIndeterminate.
//
// Writing multipath routes is not supported yet: multipath groups are
// read whole and never changed.
package route
