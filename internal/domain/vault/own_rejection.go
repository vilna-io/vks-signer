package vault

import "time"

// RejectionCause says why the node rejects a later version of a vault on its
// own, without its managers: the version's window closed with no decision by
// the node's clock (deadline), or the hub reported that the client stopped
// the revision (stopped).
//
// ENUM(deadline, stopped)
//
//go:generate go tool go-enum --values
type RejectionCause string

// RetentionCutoff is the latest instant at which both a version's deadline
// and the node's own rejection of it must lie, by the node's clock at now,
// for the node to forget that rejection: OwnRejectionRetention before now.
// Every rule that lets a rejection go uses this one cutoff.
func RetentionCutoff(now time.Time) time.Time { return now.Add(-OwnRejectionRetention) }

// OwnRejectionForgettable reports whether a rejection of the node's own of a
// version with this deadline, made at rejectedAt, may be forgotten at now:
// both lie at or before RetentionCutoff(now).
func OwnRejectionForgettable(deadline, rejectedAt, now time.Time) bool {
	cutoff := RetentionCutoff(now)

	return !deadline.After(cutoff) && !rejectedAt.After(cutoff)
}
