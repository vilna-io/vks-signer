//nolint:testpackage // exercises the unexported announced, announcedDeadline and expired deadline helpers.
package announcementresponder

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
)

func moment() time.Time { return time.Date(2026, time.September, 2, 10, 0, 0, 0, time.UTC) }

// The effective deadline is min(max(stored, announced), parent expiry), and
// each of the three terms decides a case the other two get wrong.
func TestTheEffectiveDeadlineIsTheAnnouncedOneClampedByTheParent(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		stored    time.Duration
		announced time.Duration
		parent    time.Duration
		expired   bool
		refused   bool
	}{
		"inside every term": {
			stored: time.Minute, announced: time.Minute, parent: time.Hour, expired: false,
		},
		"the Hub extended within the parent's window": {
			stored: -time.Minute, announced: 10 * time.Minute, parent: time.Hour, expired: false,
		},
		"the Hub extended PAST the parent's window": {
			// The clamp: an announcement cannot buy an attempt more time than
			// the account manifest or intent it runs under has left.
			stored: -time.Minute, announced: time.Hour, parent: -time.Second, expired: true,
		},
		"the stored deadline outlives a restamped one": {
			// A stale frame overtaking a fresh one must not shorten a window.
			stored: 10 * time.Minute, announced: -time.Minute, parent: time.Hour, expired: false,
		},
		"no announcement at all": {
			stored: -time.Minute, announced: 0, parent: time.Hour, expired: true,
		},
		"no parent known and nothing announced": {
			stored: 10 * time.Minute, announced: 0, parent: 0, expired: false,
		},
		"an announcement with no parent to cap it": {
			// Refused rather than honoured: the caller forgot the window, and
			// obeying the announcement would hold the attempt open past the
			// vault manifest or intent it belongs to.
			stored: -time.Minute, announced: time.Hour, parent: 0, refused: true,
		},
	}

	for name, want := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			attempt := &account.Attempt{ExpiresAt: moment().Add(want.stored)}

			var announcedMs int64
			if want.announced != 0 {
				announcedMs = moment().Add(want.announced).UnixMilli()
			}

			var parent time.Time
			if want.parent != 0 {
				parent = moment().Add(want.parent)
			}

			over, err := expired(attempt, announcedMs, parent, moment())

			if want.refused {
				require.ErrorIs(t, err, account.ErrUncappedDeadline)

				return
			}

			require.NoError(t, err)
			require.Equal(t, want.expired, over)
		})
	}
}

// The deadline a running reaction reads is the one the lane HOLDS, and it is
// read at the moment of the decision rather than copied at dispatch.
func TestTheAnnouncedDeadlineFollowsTheHeldValue(t *testing.T) {
	t.Parallel()

	control := pairing.Control{
		AttemptID:      ids.AttemptID(uuid.New()),
		DeadlineUnixMs: moment().Add(time.Minute).UnixMilli(),
	}

	held := func(value int64, holding bool) pairing.Deadline {
		return func(id ids.AttemptID) (int64, bool) {
			require.Equal(t, control.AttemptID, id, "the reaction asked about another attempt")

			return value, holding
		}
	}

	require.Equal(t, control.DeadlineUnixMs, announcedDeadline(announced(control), nil),
		"with no accessor the frame's own deadline is the answer")

	heldMs := moment().Add(time.Hour).UnixMilli()
	require.Equal(t, heldMs, announcedDeadline(announced(control), held(heldMs, true)),
		"an extension the lane holds never reached the reaction")

	staleMs := moment().Add(-time.Hour).UnixMilli()
	require.Equal(t, control.DeadlineUnixMs, announcedDeadline(announced(control), held(staleMs, true)),
		"a held value EARLIER than the frame's shortened the window")

	require.Equal(t, control.DeadlineUnixMs, announcedDeadline(announced(control), held(heldMs, false)),
		"a lane that no longer holds the control still answered for it")
}
