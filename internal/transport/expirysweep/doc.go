// Package expirysweep runs the signer's expiry sweep on a cadence.
//
// It owns the loop and nothing else: the unit of work is workers/expirysweep,
// which retires the due rows in bounded batches. A failed pass is reported and
// the next interval tries again, because a database that is briefly away must
// not take the signer's live ceremonies down with it.
//
// Loop kind: B, a periodic strand: one pass at start and one per interval, each
// pass draining the due rows in bounded batches. The task returns only when its
// context ends.
//
// Scaling: every replica may run it. A batch selects its rows FOR UPDATE SKIP
// LOCKED and retires them in the same statement, so replicas and a decision in
// flight take disjoint rows and no row is retired twice; a second replica only
// shortens how late a closed window reads as open.
package expirysweep
