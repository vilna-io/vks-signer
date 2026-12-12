//nolint:testpackage // settleAnnounce and leavesDue are the unexported decision under test.
package announcementresponder

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/report"
	workersannouncementresponder "github.com/vilna-io/vks-signer/internal/workers/announcementresponder"
)

// A reaction that leaves its control due because of an ordinary state of this
// process is not reported; any other failure is, once. Serial: the reporter is
// process-wide.
//
//nolint:paralleltest // registers the process-wide reporter
func TestSettleAnnounceReportsOnlyRealReactionFailures(t *testing.T) {
	var reported []error

	report.Register(func(_ context.Context, err error, _ string) { reported = append(reported, err) })
	t.Cleanup(func() { report.Register(nil) })

	expected := []error{
		workersannouncementresponder.ErrJobBusy,
		workersannouncementresponder.ErrAttemptRowSettled,
		workersannouncementresponder.ErrRelayStopped,
		workersannouncementresponder.ErrNoHubSession,
		pairing.ErrDirectoryUnreachable,
		errRunnerStopped,
	}
	for _, cause := range expected {
		require.NoError(t, new(session).settleAnnounce(t.Context(), pairing.Control{}, runnerOutcome{err: cause}))
	}

	require.Empty(t, reported, "an expected leave-due outcome was reported")

	failure := errors.New("the reaction broke")
	require.NoError(t, new(session).settleAnnounce(t.Context(), pairing.Control{}, runnerOutcome{err: failure}))
	require.Len(t, reported, 1)
	require.ErrorIs(t, reported[0], failure)
}
