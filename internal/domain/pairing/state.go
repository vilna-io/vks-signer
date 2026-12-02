package pairing

// State is the Hub pairing's persisted state: whether this signer holds a
// committed singleton binding it to a Hub. It has exactly two values -- there
// is no third stored state. An enrollment attempt pending confirmation is a
// fact of this process's memory alone (it dies with the process and is read
// through Pending), so the wire's pending_confirmation spelling is the
// transport's projection of a pending attempt over an unpaired state, never a
// value this type carries. The service hands the state out explicitly so no
// caller re-derives it from a nil pairing row.
//
// ENUM(unpaired, paired)
//
//go:generate go tool go-enum --values --template ../../../configs/go-enum-header.tmpl
type State string
