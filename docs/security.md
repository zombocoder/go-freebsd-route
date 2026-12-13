# Security

## Threat model

- **Plans** touch only the keys a caller declares, and stop when a key
  changed after the plan was made.
- **Callers** are trusted to decide which routes to change, but are
  protected from mistakes: changes to interface routes are refused,
  default routes need `AllowDefault`, routes of another origin need
  `ReplaceForeign` in `Ensure`, and `Change`/`Delete` act only when the
  table still holds what the caller read.
- **The kernel** is trusted for content but not for well-formedness:
  every length is checked, replies are bounded in size and number, and
  decoders are fuzzed. Replies must come from pid 0 and carry the
  request's sequence number.
- **Other processes** may change the tables at any time; the library
  never assumes its own view is current and reads back every change.

## Privileges

Reading needs none; inside a jail the kernel hides routes the jail may
not see. Changes need `PRIV_NET_ROUTE` (root, or root in a VNET jail).
The library never changes the process's FIB, never runs programs and
uses no cgo.

## Not covered

- Routing daemons (bird, frr) that reinstall what this package removes.
- Notification loss is not detectable: the kernel drops events silently
  when a listener's buffer is full. `Watch` bounds how long a loss goes
  unseen by its reconciliation interval.
