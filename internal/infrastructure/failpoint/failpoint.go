//go:build !qualification

// Package failpoint is the injection seam a qualification test uses to make one
// of a real binary's cleanups fail.
//
// Instrumentation and activation are separate. This file is the default build:
// Fail does nothing, so a production binary carries no injection code and reads
// no flag. The qualification build (failpoint_qualification.go) arms one stage
// from the --fail-at flag, and Fail returns an error there; only the
// qualification harness builds that way.
package failpoint

// Fail returns the error a cleanup at stage reports. In the default build it is
// always nil.
func Fail(string) error { return nil }
