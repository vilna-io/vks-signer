// Package expirysweep runs the signer's expiry sweep on a cadence.
//
// It owns the loop and nothing else: the unit of work is workers/expirysweep,
// which retires the due rows in bounded batches. A failed pass is reported and
// the next interval tries again, because a database that is briefly away must
// not take the signer's live ceremonies down with it.
package expirysweep
