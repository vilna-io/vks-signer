package bootstrap

import (
	"time"

	"github.com/rs/zerolog/log"
)

// This file takes plain values and imports no package of its own module and no
// third-party one beyond the logger: it is copied between
// services byte for byte, so a signature that named this module's configuration
// type, or a library only some of those services depend on, could not be. The
// caller reads the pool's size and the request's longest duration off the objects
// it holds and passes the numbers.

// The comparisons a binary makes at boot between what it declared and what it
// actually got. They live together because they are
// one job wearing three shapes: a reader asking what this binary warns
// about at startup should find the answer in one file rather than in the file
// of whichever resource each one happens to read.
//
// Every one of them warns and none of them acts, for reasons each states in its
// own terms below. Each also takes the effective value the caller read back off
// the built client rather than the input meant to configure it — a deploy overlay that
// dropped a query parameter leaves the input looking right, and that is
// precisely the case worth catching.

// WarnIfDrainCutsRequests compares the drain window against the longest a
// request may legitimately occupy this server. Below that, graceful shutdown
// severs requests that were still inside the time this service promised them —
// on every deploy, which is the only time anyone would see it.
//
// A warning rather than a derivation, and the asymmetry with the write window
// is the point: that one is fixed by net/http, this one is fenced from above by
// the orchestrator's termination grace period, which no process can read. A number with one
// fence outside the process stays the deployment's to set.
//
// shutdownVar is the name of the variable an operator sets the drain window
// with, so the line tells them which number to raise: this file names no
// variable of its own, because the same file is copied into services whose
// variables are not called the same.
func WarnIfDrainCutsRequests(shutdownVar string, shutdown, longest time.Duration) {
	if shutdown >= longest {
		return
	}

	log.Warn().
		Str("variable", shutdownVar).
		Dur("shutdown_timeout", shutdown).
		Dur("longest_request", longest).
		Msg("graceful shutdown is shorter than a request's own budget; a deploy will cut " +
			"requests still inside the time they were promised — raise " + shutdownVar +
			" (and check it still fits the orchestrator's grace period) or shorten the request budget")
}

// WarnIfPoolUndersized compares the pool this binary actually got against the
// concurrency it declared and warns when the pool
// cannot cover it. workload names the work in the message, so an operator
// reading the line knows which number to raise, and dsnVar names the variable
// that carries the pool's own parameters: a service with a second pool (an
// outbox relay's, a worker's) has a second variable, and the line must name the
// one this pool was built from.
//
// It warns rather than resizes, and rather than refusing to boot. Resizing would
// make the effective pool a value nobody chose and nobody can find — the
// passed-but-unapplied class is already hard enough to see. Refusing
// to boot would take down a service over a derived rule: an undersized pool is
// slower, not wrong, since the work queues on acquisition rather than fails.
//
// The caller reads the pool back from the built client, never the input
// string: a deploy overlay that replaced the database URL without its
// pool_max_conns leaves the input looking right while the pool runs on pgx's own
// default, and that is precisely the case worth catching.
func WarnIfPoolUndersized(dsnVar string, maxConns, concurrency int, workload string) {
	if maxConns >= concurrency {
		return
	}

	log.Warn().
		Int("concurrency", concurrency).
		Int("pool_max_conns", maxConns).
		Str("workload", workload).
		Str("variable", dsnVar).
		Msg("connection pool is smaller than the declared concurrency; " +
			"work will queue on acquisition — raise pool_max_conns in " + dsnVar)
}

// WarnIfPoolUnreachable is the request-serving counterpart of the comparison
// above, and it runs in the other direction on purpose. A worker's loop holds a
// connection for its whole unit, so a pool below the degree is the problem
// there. A request holds one only while it queries, so a pool *above* the
// in-flight limit is the one here: those connections cannot all be in use at
// once, because nothing can reach them.
//
// It warns for the same reasons the other one does — the number belongs to
// whoever deploys, an unreachable connection is waste rather than a fault, and
// the pool size is read back from the built client rather than from the string that
// was meant to configure it. dsnVar is the variable that string came from, as above.
func WarnIfPoolUnreachable(dsnVar string, maxConns, inFlightLimit int, workload string) {
	if maxConns <= inFlightLimit {
		return
	}

	log.Warn().
		Int("in_flight_limit", inFlightLimit).
		Int("pool_max_conns", maxConns).
		Str("workload", workload).
		Str("variable", dsnVar).
		Msg("connection pool is larger than the declared in-flight limit; " +
			"the surplus connections can never be in use — lower pool_max_conns " +
			"in " + dsnVar + ", or raise the limit")
}
