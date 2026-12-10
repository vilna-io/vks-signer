//nolint:testpackage // copied with checks.go byte for byte: no import of this module
package bootstrap

import (
	"bytes"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/require"
)

// What a check logged, read by swapping the process-wide logger — which is why
// the tests here are not parallel: one that swaps it cannot run beside one that
// writes to it. This file and checks.go are copied between services together,
// so it uses nothing from the rest of the package.
func capture(t *testing.T) *bytes.Buffer {
	t.Helper()

	var logs bytes.Buffer

	previous := log.Logger
	log.Logger = zerolog.New(zerolog.SyncWriter(&logs))

	t.Cleanup(func() { log.Logger = previous })

	return &logs
}

// A worker's loop holds a connection for its whole unit, so a pool below the
// declared concurrency is the fault, and the boundary is the assertion: exactly
// enough says nothing, one connection short says which workload to size.
//
//nolint:paralleltest // swaps the process-wide logger
func TestWarnIfPoolUndersized(t *testing.T) {
	cases := []struct {
		name        string
		maxConns    int
		concurrency int
		wantWarn    bool
	}{
		{"pool larger than the concurrency", 9, 8, false},
		{"pool exactly the concurrency", 8, 8, false},
		{"pool one short", 7, 8, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			logs := capture(t)

			WarnIfPoolUndersized("POSTGRES_WORKER_URL", tc.maxConns, tc.concurrency, "invoice expiry")

			if tc.wantWarn {
				require.Contains(t, logs.String(), "connection pool is smaller")
				require.Contains(t, logs.String(), "invoice expiry", "the line must name the workload to size")
				require.Contains(t, logs.String(), "raise pool_max_conns in POSTGRES_WORKER_URL",
					"the line must name the variable the caller passed, not one of its own")
				require.NotContains(t, logs.String(), "POSTGRES_URL")

				return
			}

			require.Empty(t, logs.String(), "a correct pairing must say nothing")
		})
	}
}

// A request holds a connection only while it queries, so the pool above the
// in-flight limit is the fault here — the opposite direction from a worker's.
//
//nolint:paralleltest // swaps the process-wide logger
func TestWarnIfPoolUnreachable(t *testing.T) {
	cases := []struct {
		name     string
		maxConns int
		inFlight int
		wantWarn bool
	}{
		{"pool smaller than the limit", 8, 32, false},
		{"pool exactly the limit", 32, 32, false},
		{"pool one above", 33, 32, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			logs := capture(t)

			WarnIfPoolUnreachable("POSTGRES_URL", tc.maxConns, tc.inFlight, "http requests")

			if tc.wantWarn {
				require.Contains(t, logs.String(), "connection pool is larger")
				require.Contains(t, logs.String(), "lower pool_max_conns in POSTGRES_URL")

				return
			}

			require.Empty(t, logs.String(), "a correct pairing must say nothing")
		})
	}
}

// The drain is compared against the longest a request may occupy the server; the
// boundary is the assertion — exactly enough says nothing, one tick short warns —
// and the line names the variable the caller passed, because the file that holds
// the check names none.
//
//nolint:paralleltest // swaps the process-wide logger
func TestWarnIfDrainCutsRequests(t *testing.T) {
	const longest = 10 * time.Second

	cases := []struct {
		name     string
		drain    time.Duration
		wantWarn bool
	}{
		{"drain longer than the longest request", longest + time.Second, false},
		{"drain exactly the longest request", longest, false},
		{"drain one tick short", longest - time.Millisecond, true},
		{"drain far shorter", longest / 2, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			logs := capture(t)

			WarnIfDrainCutsRequests("HTTP_DRAIN_TIMEOUT", tc.drain, longest)

			if tc.wantWarn {
				require.Contains(t, logs.String(), "graceful shutdown is shorter")
				require.Contains(t, logs.String(), "raise HTTP_DRAIN_TIMEOUT")
				require.NotContains(t, logs.String(), "HTTP_SHUTDOWN_TIMEOUT")

				return
			}

			require.Empty(t, logs.String(), "a correct pairing must say nothing")
		})
	}
}
