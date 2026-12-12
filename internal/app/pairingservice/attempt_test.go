//nolint:testpackage // exercises the unexported pendingAttempt store (store, take, cancel, deadline, zero): zeroization of a pending attempt's secrets is observable only on the value the exported API never returns.
package pairingservice

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
)

// zeroizationSecret is the byte pattern each test below looks for. It is not
// all zeroes for the obvious reason: a buffer that was never written would
// pass an "is zero" assertion.
const zeroizationSecret = "vksenroll:v1:A-CREDENTIAL-IN-MEMORY"

// Retain an alias to the credential buffer to verify that every terminal path
// overwrites its bytes, rather than merely hiding the pending projection.
func TestTheHeldTokenIsZeroizedOnEveryPathTheSpecificationNames(t *testing.T) {
	t.Parallel()

	cases := map[string]func(t *testing.T, holder *Attempt, now time.Time){
		"on confirm": func(t *testing.T, holder *Attempt, now time.Time) {
			t.Helper()

			taken, err := holder.take(now)
			require.NoError(t, err)

			taken.zero()
		},
		"on cancel": func(t *testing.T, holder *Attempt, _ time.Time) {
			t.Helper()

			holder.cancel()
		},
		"on process exit": func(t *testing.T, holder *Attempt, _ time.Time) {
			t.Helper()

			require.NoError(t, holder.Close())
			require.True(t, holder.Closed())
		},
	}

	for name, act := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			now := time.Unix(1_700_000_000, 0).UTC()
			holder := NewAttempt()
			retained := storeTestAttempt(t, holder, now, time.Hour)

			require.Equal(t, []byte(zeroizationSecret), retained.Bytes(),
				"the fixture did not put a credential in the buffer")

			act(t, holder, now)

			requireZeroed(t, retained)
		})
	}
}

// Timeout is the fourth, and it is a timer rather than only a check on the next
// access: an attempt nobody asks about again would otherwise keep the
// credential in memory until the process ended.
func TestTheHeldTokenIsZeroizedWhenItsWindowPassesWithNobodyAsking(t *testing.T) {
	t.Parallel()

	now := time.Now()
	holder := NewAttempt()
	retained := storeTestAttempt(t, holder, now, 20*time.Millisecond)

	require.Equal(t, []byte(zeroizationSecret), retained.Bytes())

	// Nothing reads the holder here. That is the point: a lazy check would
	// leave the buffer intact until somebody happened to ask.
	require.Eventually(t, func() bool {
		return allZero(retained.Bytes())
	}, 2*time.Second, 5*time.Millisecond,
		"the pending token was still in memory after its window passed")
}

// An attempt installed after an earlier one expired is held for its own
// window, not swept up by the expiry that preceded it.
//
// The narrower race — a timer whose callback had already begun when its
// attempt was taken, arriving after a new one was installed — is guarded by
// expire's own identity check, and has no isolating mutation: Timer.Stop
// already removes every timer a test can arrange deterministically. The check
// is kept and named rather than dropped for being unprovable.
func TestALaterAttemptSurvivesTheExpiryThatPrecededIt(t *testing.T) {
	t.Parallel()

	now := time.Now()
	holder := NewAttempt()

	first := storeTestAttempt(t, holder, now, 20*time.Millisecond)

	require.Eventually(t, func() bool { return allZero(first.Bytes()) },
		2*time.Second, 5*time.Millisecond)

	second := storeTestAttempt(t, holder, time.Now(), time.Hour)

	time.Sleep(50 * time.Millisecond)

	require.Equal(t, []byte(zeroizationSecret), second.Bytes(),
		"a stale timer discarded the attempt that replaced the one it was armed for")
}

// A closed holder installs nothing: the process has decided to stop, and an
// attempt accepted after that would never be zeroized by anything.
func TestAClosedHolderRefusesToHoldAnything(t *testing.T) {
	t.Parallel()

	now := time.Unix(1_700_000_000, 0).UTC()
	holder := NewAttempt()

	require.NoError(t, holder.Close())
	require.NoError(t, holder.Close(), "Close is idempotent")

	candidate, retained := testAttempt(now, time.Hour)

	_, err := holder.store(now, candidate)
	require.Error(t, err)
	require.Nil(t, holder.pending(now))
	requireZeroed(t, retained)
}

// The holder is a value a log line or a panic could render. Nothing in any
// rendering of it may be the credential it is holding.
func TestNoRenderingOfTheHolderCarriesTheToken(t *testing.T) {
	t.Parallel()

	now := time.Unix(1_700_000_000, 0).UTC()
	holder := NewAttempt()
	storeTestAttempt(t, holder, now, time.Hour)

	for _, rendering := range []string{
		fmt.Sprintf("%v", holder),
		fmt.Sprintf("%+v", holder),
		fmt.Sprintf("%#v", holder),
		fmt.Sprintf("%v", *holder.current),
		fmt.Sprintf("%+v", *holder.current),
		fmt.Sprintf("%#v", *holder.current),
		fmt.Sprintf("%d", holder.current.Token),
		fmt.Sprintf("%s", holder.current.Token),
		fmt.Sprintf("%x", holder.current.Token),
	} {
		require.NotContains(t, rendering, zeroizationSecret,
			"a rendering of the pending attempt carried the credential")
	}
}

// ── fixtures ──────────────────────────────────────────────────────────────

func storeTestAttempt(t *testing.T, holder *Attempt, now time.Time, window time.Duration) *secret.Buf {
	t.Helper()

	candidate, retained := testAttempt(now, window)

	_, err := holder.store(now, candidate)
	require.NoError(t, err)

	return retained
}

// testAttempt returns a pending attempt and the buffer it holds. The buffer is
// returned so a test can keep looking at the same bytes the holder zeroizes.
func testAttempt(now time.Time, window time.Duration) (*pendingAttempt, *secret.Buf) {
	token := secret.WrapBuf([]byte(zeroizationSecret))

	return &pendingAttempt{
		Token:    token,
		endpoint: "http://hub.internal:8081",
		begin: pairing.EnrollmentBegin{
			HubID:             ids.HubID(uuid.Must(uuid.NewV7())),
			IdentityPublicKey: []byte{0x01, 0x02},
			Challenge:         []byte("challenge"),
			RelayAddress:      "hub.internal:9443",
			ExpiresAt:         now.Add(window),
		},
		fingerprint: "sha256:" + "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		deadline:    now.Add(window),
	}, token
}

func requireZeroed(t *testing.T, buf *secret.Buf) {
	t.Helper()

	require.NotEmpty(t, buf.Bytes(), "an emptied buffer would pass this trivially")
	require.True(t, allZero(buf.Bytes()),
		"the retained buffer still holds the credential: %v", buf.Bytes())
}

func allZero(value []byte) bool {
	for _, b := range value {
		if b != 0 {
			return false
		}
	}

	return true
}

// A failed COMMIT happens after take has detached the token and stopped its timer.
// Confirmation must still clear the bytes before returning the transaction error.
func TestConfirmAuthenticatedZeroizesDetachedAttemptOnCommitFailure(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_700_000_000, 0).UTC()
	holder := NewAttempt()
	retained := storeTestAttempt(t, holder, now, time.Hour)
	tokenBytes := retained.Bytes()
	require.Equal(t, []byte(zeroizationSecret), tokenBytes)
	commitErr := errors.New("authorization transaction commit failed")
	service := &Service{
		attempt:    holder,
		manager:    failedAttemptCommit{err: commitErr},
		authorizer: attemptAuthorizer{},
		now:        func() time.Time { return now },
	}
	_, err := service.ConfirmAuthenticated(t.Context(), auth.Principal{})
	require.ErrorIs(t, err, commitErr)
	require.Nil(t, holder.current, "the successful callback must have detached the attempt")
	require.Nil(t, holder.expiry, "take must have stopped the expiry timer")
	require.Equal(t, make([]byte, len(tokenBytes)), tokenBytes, "commit failure left the detached token in memory")
}

type failedAttemptCommit struct{ err error }

func (m failedAttemptCommit) Do(ctx context.Context, fn func(context.Context) error) error {
	err := fn(ctx)
	if err != nil {
		return err
	}

	return m.err
}

type attemptAuthorizer struct{}

func (attemptAuthorizer) Authorize(context.Context, auth.Principal, auth.Action, []auth.UserID) (auth.Actor, error) {
	return auth.Actor{}, nil
}
