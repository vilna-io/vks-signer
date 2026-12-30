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
