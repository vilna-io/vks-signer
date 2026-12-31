package announcementresponder_test

import (
	"bytes"
	"strings"
	"sync"
	"testing"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/require"
)

// dropLogBudget is the bound selftest.go holds the lines of undecodable
// challenges to.
const dropLogBudget = 8

// captureLog routes the process log to a buffer for the test's length.
func captureLog(t *testing.T) *lockedBuffer {
	t.Helper()

	logs := &lockedBuffer{mu: sync.Mutex{}, buf: bytes.Buffer{}}
	previous := log.Logger
	log.Logger = zerolog.New(logs)

	t.Cleanup(func() { log.Logger = previous })

	return logs
}

// lockedBuffer is a log sink the worker's goroutines write to safely.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.buf.Write(p)
}

// An activation request whose challenge does not decode is left unanswered
// and logged within the drop log's budget: two thousand of them write at most
// the budget's lines and one more, each a warning naming its reason and
// nothing the frame carried.
//
//nolint:paralleltest // swaps the global zerolog writer.
func TestAnUndecodableChallengeStaysInsideTheDropLogBudget(t *testing.T) {
	logs := captureLog(t)

	h := newHarness(t)
	sample := newFixture(t)

	for range 2000 {
		control := sample.activationControl(attemptID(t))
		control.Canonical = []byte("not a challenge")

		require.Nil(t, h.announce(t, control), "an undecodable challenge was answered")
	}

	var lines []string

	for line := range strings.SplitSeq(strings.TrimSpace(logs.buf.String()), "\n") {
		if strings.Contains(line, "challenge does not decode") {
			lines = append(lines, line)
		}
	}

	require.NotEmpty(t, lines)
	require.LessOrEqual(t, len(lines), dropLogBudget+1)

	for _, line := range lines {
		require.Contains(t, line, "challenge_invalid")
		require.Contains(t, line, `"level":"warn"`, "an undecodable challenge is not a warning to the operator")
		require.NotContains(t, line, "not a challenge", "a line names the frame's bytes")
	}
}
