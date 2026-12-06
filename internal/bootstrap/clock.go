package bootstrap

import "time"

// Clock is the process's one production clock: the instant, in UTC. A binary
// passes it to every service and worker that stamps or compares an instant, as
// a plain `now func() time.Time`; the domain never reads the clock itself, and
// a test passes a function that returns a fixed instant. UTC by construction
// means no value derived from it needs a later `.UTC()`.
func Clock() time.Time {
	return time.Now().UTC()
}
