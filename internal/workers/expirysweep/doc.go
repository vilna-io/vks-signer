// Package expirysweep retires the signer's undecided work whose window closed.
//
// A transaction intent that nobody decided or finished signing, and a vault
// invitation nobody accepted, stay in their open state in the database after
// their window ends; only the decision endpoints know the window closed and
// refuse. A transfer try stays stored until the next try of its account and
// key epoch replaces it or the hub aborts it, and neither has to happen; the
// count of the self-tests of an account and key epoch outlives every try. This
// package is the unit that writes the outcome: one Sweep moves every due
// intent and invitation to expired and deletes every try and every self-test
// count whose window ended, in bounded batches.
//
// The unit holds no state and no goroutine. The loop that calls it on a
// cadence lives in transport/expirysweep, as the relay's does in
// transport/announcementresponder. Because a row is selected and retired in one
// statement that skips rows another transaction holds, a sweep may run beside a
// decision, a second sweep or a restart without waiting on them or retiring a
// row twice.
//
// Poison: none. A row is retired by a statement that depends on nothing but its
// own window, so no row can fail to be retired for good; a failed statement
// leaves every row due and the next pass retries it.
package expirysweep
