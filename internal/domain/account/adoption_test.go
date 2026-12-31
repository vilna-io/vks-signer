package account_test

import (
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// baseAttempt is a live DKG attempt over a declared account and epoch, with a
// request body and a deadline as it was adopted.
func baseAttempt() *account.Attempt {
	return &account.Attempt{
		AttemptID:    ids.AttemptID(uuid.Must(uuid.NewV7())),
		AccountID:    ids.AccountID(uuid.Must(uuid.NewV7())),
		KeyEpoch:     0,
		Kind:         account.AttemptKindDKG,
		State:        account.AttemptStateRunning,
		RequestBytes: []byte{0x01, 0x02},
		RequestHash:  "sha256:aa",
		ExpiresAt:    time.UnixMilli(10_000).UTC(),
	}
}

// Deadline refreshes do not change an adopted attempt's identity.
func TestSameAdoptionIgnoresTheDeadline(t *testing.T) {
	t.Parallel()

	stored := baseAttempt()

	restamped := stored.Clone()
	restamped.ExpiresAt = time.UnixMilli(90_000).UTC()
	require.True(t, stored.SameAdoption(restamped))

	same := stored.Clone()
	require.True(t, stored.SameAdoption(same))
}

// TestSameImmutableInputIncludesTheDeadline is the other half of the split:
// the persistence conflict test DOES compare the adopted deadline, because it
// asks whether the stored row may be replaced by what arrived -- a request
// with a different deadline under one identifier is a different adoption.
func TestSameImmutableInputIncludesTheDeadline(t *testing.T) {
	t.Parallel()

	stored := baseAttempt()

	restamped := stored.Clone()
	restamped.ExpiresAt = time.UnixMilli(90_000).UTC()
	require.False(t, stored.SameImmutableInput(restamped))

	same := stored.Clone()
	same.ExpiresAt = time.UnixMilli(10_000).UTC()
	require.True(t, stored.SameImmutableInput(same))
}

func TestSameAdoptionRejectsEveryOtherDrift(t *testing.T) {
	t.Parallel()

	stored := baseAttempt()

	cases := map[string]func(*account.Attempt){
		"different attempt id": func(a *account.Attempt) {
			a.AttemptID = ids.AttemptID(uuid.Must(uuid.NewV7()))
		},
		"different account": func(a *account.Attempt) {
			a.AccountID = ids.AccountID(uuid.Must(uuid.NewV7()))
		},
		"different key epoch": func(a *account.Attempt) { a.KeyEpoch = 4 },
		"different kind":      func(a *account.Attempt) { a.Kind = account.AttemptKindActivation },
		"different request hash": func(a *account.Attempt) {
			a.RequestHash = "sha256:bb"
		},
		"different request bytes": func(a *account.Attempt) {
			a.RequestBytes = []byte{0x01, 0x03}
		},
	}

	for name, drift := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			other := stored.Clone()
			drift(other)
			require.False(t, stored.SameAdoption(other), name)
		})
	}

	require.False(t, stored.SameAdoption(nil))
	require.False(t, (*account.Attempt)(nil).SameAdoption(stored))
}

func TestAttemptStateTerminalIsFailClosed(t *testing.T) {
	t.Parallel()

	want := map[account.AttemptState]bool{
		account.AttemptStatePending:         false,
		account.AttemptStateRunning:         false,
		account.AttemptStateSucceeded:       true,
		account.AttemptStateFailed:          true,
		account.AttemptStateExpired:         true,
		account.AttemptStateNativeStateLost: true,
	}

	require.Len(t, account.AttemptStateValues(), len(want), "every declared state is classified exactly once")
	for state, terminal := range want {
		require.Equal(t, terminal, state.Terminal(), "state %q", state)
	}

	// The default arm answers for undeclared values too: refusing to run
	// native work under a row nobody can read is the fail-closed default.
	require.True(t, account.AttemptState("unknown").Terminal())
}

func TestRemintableIsExactlyTheThreeReasons(t *testing.T) {
	t.Parallel()

	require.False(t, (*account.Attempt)(nil).Remintable())

	// Live attempts are not remintable even with a remintable reason recorded:
	// two identifiers are two control keys, and one intent must not sign twice.
	live := baseAttempt()
	reason := account.AttemptFailureNativeStateLost.String()
	live.ErrorCode = null.From(reason)
	require.False(t, live.Remintable())

	// code is the recorded reason; "" means none was recorded.
	cases := []struct {
		state account.AttemptState
		code  string
		want  bool
	}{
		{account.AttemptStateNativeStateLost, account.AttemptFailureNativeStateLost.String(), true},
		{account.AttemptStateExpired, account.AttemptFailureDeadlinePassed.String(), true},
		{account.AttemptStateExpired, account.AttemptFailureNativeStateLost.String(), true},
		{account.AttemptStateNativeStateLost, account.AttemptFailureDeadlinePassed.String(), true},
		{account.AttemptStateFailed, account.AttemptFailureReplaced.String(), true},
		// The mirror case: a real refusal recorded under the same
		// AttemptStateFailed the Hub's abort also uses stays non-remintable.
		// Only the reason decides -- the state alone never does.
		{account.AttemptStateFailed, account.AttemptFailureSuperseded.String(), false},
		{account.AttemptStateFailed, account.AttemptFailureLibraryFailed.String(), false},
		{account.AttemptStateFailed, "manifest_invalid", false},
		{account.AttemptStateSucceeded, "", false},
		{account.AttemptStateNativeStateLost, "", false},
	}

	for _, testCase := range cases {
		attempt := baseAttempt()
		attempt.State = testCase.state
		if testCase.code != "" {
			code := testCase.code
			attempt.ErrorCode = null.From(code)
		}

		require.Equal(t, testCase.want, attempt.Remintable(), "state %q code %q", testCase.state, testCase.code)
	}
}

// A participant without a collected result may retry; a result holder may not.
func TestRepointableWidensRemintableForTheNonResultParticipant(t *testing.T) {
	t.Parallel()

	require.False(t, (*account.Attempt)(nil).Repointable())

	nonResult := baseAttempt()
	nonResult.Kind = account.AttemptKindSigning
	nonResult.State = account.AttemptStateSucceeded
	require.Empty(t, nonResult.ResponseBytes)
	require.True(
		t,
		nonResult.Repointable(),
		"a signing attempt that succeeded without storing a response may be repointed",
	)

	resultParty := nonResult.Clone()
	resultParty.ResponseBytes = []byte{0x01}
	responseHash := "sha256:aa"
	resultParty.ResponseHash = null.From(responseHash)
	require.False(t, resultParty.Repointable(), "a succeeded attempt that holds response bytes refuses a replacement")

	// The widening is signing-only: a DKG or activation attempt that succeeded
	// without a response is a real anomaly, not the non-result case.
	dkgSucceeded := baseAttempt()
	dkgSucceeded.State = account.AttemptStateSucceeded
	require.Empty(t, dkgSucceeded.ResponseBytes)
	require.False(t, dkgSucceeded.Repointable())

	// And the plain Remintable cases still qualify through Repointable.
	expired := baseAttempt()
	expired.State = account.AttemptStateExpired
	expiredReason := account.AttemptFailureDeadlinePassed.String()
	expired.ErrorCode = null.From(expiredReason)
	require.True(t, expired.Repointable())
}

func TestEffectiveDeadlineAppliesAllThreeTerms(t *testing.T) {
	t.Parallel()

	parent := time.UnixMilli(100_000).UTC()

	// Nothing announced: the stored deadline stands, capped by the parent.
	stored := baseAttempt()
	deadline, err := stored.EffectiveDeadline(0, parent)
	require.NoError(t, err)
	require.Equal(t, time.UnixMilli(10_000).UTC(), deadline)

	// Nothing announced and no parent: the stored deadline stands alone.
	deadline, err = stored.EffectiveDeadline(0, time.Time{})
	require.NoError(t, err)
	require.Equal(t, time.UnixMilli(10_000).UTC(), deadline)

	// An earlier announcement never shortens the adopted deadline.
	deadline, err = stored.EffectiveDeadline(5_000, parent)
	require.NoError(t, err)
	require.Equal(t, time.UnixMilli(10_000).UTC(), deadline)

	// A later announcement extends it...
	deadline, err = stored.EffectiveDeadline(50_000, parent)
	require.NoError(t, err)
	require.Equal(t, time.UnixMilli(50_000).UTC(), deadline)

	// ...but never past the parent window.
	deadline, err = stored.EffectiveDeadline(500_000, parent)
	require.NoError(t, err)
	require.Equal(t, time.UnixMilli(100_000).UTC(), deadline)

	// An announcement without a parent window is refused: an uncapped
	// deadline would hold an attempt open past the vault or intent it runs
	// under, and the harm is invisible if it is tolerated.
	_, err = stored.EffectiveDeadline(50_000, time.Time{})
	require.ErrorIs(t, err, account.ErrUncappedDeadline)
}
