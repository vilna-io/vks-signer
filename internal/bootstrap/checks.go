package bootstrap

import (
	"time"

	"github.com/rs/zerolog/log"
)

// This file takes plain values and imports no package of its own module and no
// third-party one beyond the logger: it is copied between
// services byte for byte, so a signature that named this module's configuration
// type, or a library only some of those services depend on, could not be. The
// caller reads the request's longest duration off the configuration it holds and
// passes the numbers.

// The comparison a binary makes at boot between the drain window it configured
// and the longest request it promised. A reader asking what this binary warns
// about at startup finds the answer in this file. It warns and does not act,
// for the reasons its comment states.
//
// The connection pool is not compared here, in either direction: a pool smaller
// than the work in flight is an ordinary configuration, and its saturation is
// read from the pool's own metrics.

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
