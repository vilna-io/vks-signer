package pairingservice_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	coreidentity "github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	domainsettings "github.com/vilna-io/vks-signer/internal/domain/settings"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// secondSecret is the other credential the conflict tests offer. Like every
// enrollment secret it is exactly 32 bytes.
const (
	secondSecret = "A-SECOND-ENROLLMENT-SECRET-32BYT"
	thirdSecret  = "A-THIRD-ENROLLMENT-SECRET-32BYTE"
)

// Begin holds the token in one bounded in-memory attempt and hands back the
// Hub's public projection. The projection is what a manager compares before
// confirming, and it carries no part of the credential that produced it.
func TestBeginProjectsTheHubAndKeepsTheTokenOutOfTheProjection(t *testing.T) {
	t.Parallel()

	fixture := newFixture(t)

	pending, err := fixture.service.Begin(t.Context(), fixture.token)
	require.NoError(t, err)

	require.Equal(t, fixture.hub.id.UUID(), pending.Item.HubID)
	require.Equal(t, fixture.hub.public, pending.Item.IdentityPublicKey)
	require.Equal(t,
		string(coreidentity.PublicKey(fixture.hub.public).Fingerprint()), pending.Item.IdentityFingerprint)
	require.Equal(t, testRelayAddress, pending.Item.Endpoint)
	require.Equal(t, []byte("hub-minted-challenge"), pending.Item.Challenge)
	require.Equal(t, 1, fixture.enrollment.beginCalls)

	requireNoToken(t, fixture.token, pending)
}

// A retry of the SAME token is idempotent and answers from the attempt this
// process already holds: the manager reloading the page must see the same Hub
// identity, and a second exchange would be a second thing that can differ.
func TestBeginRetriesTheSameTokenFromTheHeldAttempt(t *testing.T) {
	t.Parallel()

	fixture := newFixture(t)

	first, err := fixture.service.Begin(t.Context(), fixture.token)
	require.NoError(t, err)

	second, err := fixture.service.Begin(t.Context(), fixture.token)
	require.NoError(t, err)

	require.Equal(t, first, second)
	require.Equal(t, 1, fixture.enrollment.beginCalls, "a retry must not open a second Hub exchange")
}

// A DIFFERENT token while one is pending is refused rather than allowed to
// replace it: replacing would let a second credential silently take over the
// attempt a manager is in the middle of confirming. The manager cancels first.
func TestBeginRefusesASecondDifferentTokenWhileOneIsPending(t *testing.T) {
	t.Parallel()

	fixture := newFixture(t)

	first, err := fixture.service.Begin(t.Context(), fixture.token)
	require.NoError(t, err)

	other := mintToken(t, secondSecret)

	_, err = fixture.service.Begin(t.Context(), other)
	require.ErrorIs(t, err, pairing.ErrEnrollmentPending)

	// Refused from what this process already holds, before any Hub is
	// contacted: a second credential must not cost an outbound exchange the
	// manager did not ask for, and the Hub must not see a token whose pairing
	// this signer has already decided it will not begin.
	require.Equal(t, 1, fixture.enrollment.beginCalls,
		"a conflicting token reached the Hub before the holder was asked")

	// The first attempt survives untouched — a refusal must not be a way to
	// discard someone else's pending confirmation.
	require.Equal(t, first.Item, *fixture.service.Pending().Item)
}

// A pairing committed while an attempt is still held makes that attempt moot.
// Retrying the same token then reports the singleton rather than answering
// from an attempt the pairing read beside it already contradicts.
func TestBeginRefusesARetryOnceAPairingIsCommitted(t *testing.T) {
	t.Parallel()

	fixture := newFixture(t)

	_, err := fixture.service.Begin(t.Context(), fixture.token)
	require.NoError(t, err)

	fixture.repo.current = committedPairing(t)

	_, err = fixture.service.Begin(t.Context(), fixture.token)
	require.ErrorIs(t, err, pairing.ErrAlreadyPaired)
	require.Equal(t, 1, fixture.enrollment.beginCalls)
}

// The attempt is bounded. Once its window has passed nothing is pending, and
// a later token begins cleanly rather than colliding with a dead one.
func TestBeginReplacesAnExpiredAttempt(t *testing.T) {
	t.Parallel()

	fixture := newFixture(t)

	_, err := fixture.service.Begin(t.Context(), fixture.token)
	require.NoError(t, err)

	fixture.clock.advance(attemptTTL + time.Second)
	require.Nil(t, fixture.service.Pending().Item, "an expired attempt is not pending")

	other := mintToken(t, secondSecret)

	_, err = fixture.service.Begin(t.Context(), other)
	require.NoError(t, err)
	require.Equal(t, 2, fixture.enrollment.beginCalls)
}

// The attempt's deadline is the earlier of the Hub's own token expiry and this
// process's cap. A Hub that offers a week-long window does not get one.
func TestBeginCapsTheAttemptWindowAtTheConfiguredTTL(t *testing.T) {
	t.Parallel()

	fixture := newFixture(t)
	fixture.enrollment.expiresAt = fixture.clock.now.Add(7 * 24 * time.Hour)

	pending, err := fixture.service.Begin(t.Context(), fixture.token)
	require.NoError(t, err)

	require.Equal(t, fixture.clock.now.Add(attemptTTL), pending.Item.ExpiresAt)
}

func TestBeginTakesTheHubExpiryWhenItIsSooner(t *testing.T) {
	t.Parallel()

	fixture := newFixture(t)
	fixture.enrollment.expiresAt = fixture.clock.now.Add(time.Minute)

	pending, err := fixture.service.Begin(t.Context(), fixture.token)
	require.NoError(t, err)

	require.Equal(t, fixture.clock.now.Add(time.Minute), pending.Item.ExpiresAt)
}

// A token that is not a vksenroll:v1 credential is refused locally, before any
// Hub is contacted: an unparseable token names no Hub to contact.
func TestBeginRefusesAMalformedTokenWithoutContactingAnyHub(t *testing.T) {
	t.Parallel()

	for name, token := range malformedTokens(t) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			fixture := newFixture(t)

			_, err := fixture.service.Begin(t.Context(), token)
			require.ErrorIs(t, err, pairing.ErrTokenMalformed)
			require.Zero(t, fixture.enrollment.beginCalls, "a malformed token reached a Hub")
			require.Nil(t, fixture.service.Pending().Item)

			requireNoToken(t, token, err)
		})
	}
}

// The token's own relay address and the Hub's answer must agree before the
// attempt is held at all: a token minted for one relay and answered by a Hub
// naming another is a substitution, caught before the manager is ever shown a
// fingerprint to confirm.
func TestBeginRefusesAHubWhoseRelayAddressIsNotTheTokensOwn(t *testing.T) {
	t.Parallel()

	fixture := newFixture(t)
	fixture.enrollment.relay = "attacker.internal:9443"

	_, err := fixture.service.Begin(t.Context(), fixture.token)
	require.ErrorIs(t, err, pairing.ErrHubSubstitution)
	require.Nil(t, fixture.service.Pending().Item, "a refused begin must hold nothing")
}

// An already paired signer begins nothing: pairing is a singleton, and the
// refusal comes before the token is spent against a Hub.
func TestBeginRefusesWhenAPairingIsAlreadyCommitted(t *testing.T) {
	t.Parallel()

	fixture := newFixture(t)
	fixture.repo.current = committedPairing(t)

	_, err := fixture.service.Begin(t.Context(), fixture.token)
	require.ErrorIs(t, err, pairing.ErrAlreadyPaired)
	require.Zero(t, fixture.enrollment.beginCalls)
	require.Nil(t, fixture.service.Pending().Item)
}

// A Hub answer this signer cannot use is not turned into a pending attempt a
// manager would be asked to confirm.
func TestBeginRefusesAnUnusableHubAnswer(t *testing.T) {
	t.Parallel()

	for name, mutate := range map[string]func(*stubEnrollment){
		"an identity key that is not a key": func(e *stubEnrollment) { e.hub.public = []byte{0x01} },
		"an all-zero identity key":          func(e *stubEnrollment) { e.hub.public = make([]byte, 32) },
		"an empty challenge":                func(e *stubEnrollment) { e.challengeOverride = []byte{} },
		"an empty relay address":            func(e *stubEnrollment) { e.relay = "" },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			fixture := newFixture(t)
			mutate(fixture.enrollment)

			_, err := fixture.service.Begin(t.Context(), fixture.token)
			require.Error(t, err)
			require.Nil(t, fixture.service.Pending().Item)
		})
	}
}

// Confirm signs exactly the enrollment challenge artifact the Hub issued,
// binding both of this signer's public keys under one signature so neither can
// be swapped afterwards.
func TestConfirmSignsTheEnrollmentChallengeBoundToBothKeys(t *testing.T) {
	t.Parallel()

	fixture := newFixture(t)

	pending, err := fixture.service.Begin(t.Context(), fixture.token)
	require.NoError(t, err)

	_, err = fixture.service.Confirm(t.Context())
	require.NoError(t, err)

	submission := fixture.enrollment.lastSubmission
	require.Equal(t, fixture.identity.metadata.SignerID, submission.SignerID)
	require.Equal(t, []byte(fixture.identity.metadata.IdentityPublicKey), submission.IdentityPublicKey)
	require.Equal(t, []byte(fixture.identity.metadata.EncryptionPublicKey), submission.EncryptionPublicKey)
	require.Equal(t, fixture.clock.now.UnixMilli(), submission.SignedAtUnixMs)
	require.Equal(t, fixture.token, submission.Token, "the Hub is given the whole token it minted")

	challenge := artifacts.EnrollmentChallenge{
		Version:             artifacts.EnrollmentChallengeVersion,
		ProtocolVersion:     protocol.SignerProtocolV1,
		SignerID:            fixture.identity.metadata.SignerID.UUID(),
		HubID:               pending.Item.HubID,
		Challenge:           pending.Item.Challenge,
		IdentityPublicKey:   fixture.identity.metadata.IdentityPublicKey,
		EncryptionPublicKey: fixture.identity.metadata.EncryptionPublicKey,
		SignedAtUnixMs:      fixture.clock.now.UnixMilli(),
		IdentitySignature:   submission.ChallengeSignature,
	}
	require.NoError(t, challenge.Verify(fixture.identity.metadata.IdentityPublicKey))

	require.Len(t, fixture.identity.signed, 1)
	require.Equal(t, challenge.Canonical(), []byte(fixture.identity.signed[0]),
		"the custodian signs the canonical body and nothing else")
}

// The committed pairing is the identity the manager confirmed, and the
// endpoint it stores is the relay address the runtime dials. Its audit event
// is written in the same transaction.
func TestConfirmCommitsTheSingletonAndItsAuditTogether(t *testing.T) {
	t.Parallel()

	fixture := newFixture(t)

	_, err := fixture.service.Begin(t.Context(), fixture.token)
	require.NoError(t, err)

	committed, err := fixture.service.Confirm(t.Context())
	require.NoError(t, err)

	require.Equal(t, fixture.hub.id.UUID(), committed.Item.HubID)
	require.Equal(t, fixture.hub.public, committed.Item.IdentityPublicKey)
	require.Equal(t,
		string(coreidentity.PublicKey(fixture.hub.public).Fingerprint()), committed.Item.IdentityFingerprint)
	require.Equal(t, testRelayAddress, committed.Item.Endpoint,
		"the persisted endpoint is the token endpoint")
	require.Equal(t, fixture.clock.now, committed.Item.PairedAt)
	// SessionGeneration is not a projected field — the signer process owns it
	// and nothing on the manager's surface reads it — so the fresh pairing's
	// zero generation is asserted on the row that was inserted.
	require.Equal(t, int64(0), fixture.repo.inserted[0].SessionGeneration)

	require.Len(t, fixture.repo.inserted, 1)
	require.Equal(t, 1, fixture.repo.locks,
		"the singleton must be serialized inside the transaction that inserts it")
	require.True(t, fixture.repo.lockedBeforeRead,
		"the advisory lock must be taken before the singleton is read: a row lock on an "+
			"absent row locks nothing, so a read that came first would race")
	require.Equal(t, []audit.EventType{audit.EventTypeHubPaired}, fixture.auditor.events)
	require.Equal(t, 4, fixture.manager.calls, "the pairing and its audit share one transaction")
	require.Equal(t, 4, fixture.manager.committed)

	require.Nil(t, fixture.service.Pending().Item, "a confirmed attempt is zeroized")
	require.False(t, fixture.enrollment.insideTransaction,
		"the Hub was called inside the decision transaction")
}

// Confirmation persists the single raw endpoint used for enrollment and Connect.
func TestConfirmStoresSingleRawEndpoint(t *testing.T) {
	t.Parallel()

	fixture := newFixture(t)

	_, err := fixture.service.Begin(t.Context(), fixture.token)
	require.NoError(t, err)

	committed, err := fixture.service.Confirm(t.Context())
	require.NoError(t, err)

	require.NotContains(t, fmt.Sprintf("%+v", committed), testHubURL)
}

// An audit append that fails takes the pairing with it: an unrecorded pairing
// is exactly the state the chain exists to make impossible.
func TestConfirmRollsBackThePairingWhenTheAuditFails(t *testing.T) {
	t.Parallel()

	fixture := newFixture(t)
	fixture.auditor.err = errors.New("the chain is unavailable")

	_, err := fixture.service.Begin(t.Context(), fixture.token)
	require.NoError(t, err)

	_, err = fixture.service.Confirm(t.Context())
	require.Error(t, err)

	require.Equal(t, 4, fixture.manager.calls)
	require.Equal(
		t,
		3,
		fixture.manager.committed,
		"only authorization and attempt publication commit; the business write rolls back",
	)
}

// The three values the manager confirmed are compared byte for byte against
// what completing the enrollment returned. Any disagreement persists nothing.
func TestConfirmPersistsNothingWhenTheHubSubstitutesWhatItAlreadyAnswered(t *testing.T) {
	t.Parallel()

	otherHubID := ids.HubID(uuid.Must(uuid.NewV7()))
	otherKey, _, err := coreidentity.Generate(nil)
	require.NoError(t, err)

	for name, substitute := range map[string]func(*stubEnrollment){
		"another Hub id":        func(e *stubEnrollment) { e.completeHubID = &otherHubID },
		"another identity key":  func(e *stubEnrollment) { e.completeKey = otherKey },
		"another relay address": func(e *stubEnrollment) { e.completeRelay = "attacker.internal:9443" },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			fixture := newFixture(t)
			substitute(fixture.enrollment)

			_, beginErr := fixture.service.Begin(t.Context(), fixture.token)
			require.NoError(t, beginErr)

			_, confirmErr := fixture.service.Confirm(t.Context())
			require.ErrorIs(t, confirmErr, pairing.ErrHubSubstitution)

			require.Empty(t, fixture.repo.inserted, "a substituted completion was persisted")
			require.Empty(t, fixture.auditor.events)
			require.Equal(
				t,
				3,
				fixture.manager.calls,
				"only authorization and attempt publication run before substitution refusal",
			)
			require.Nil(t, fixture.service.Pending().Item, "the attempt is zeroized either way")
		})
	}
}

// Confirming with nothing pending is a stable refusal, not a panic and not a
// silent success. A restarted API process is in exactly this state.
func TestConfirmRefusesWithNothingPending(t *testing.T) {
	t.Parallel()

	fixture := newFixture(t)

	_, err := fixture.service.Confirm(t.Context())
	require.ErrorIs(t, err, pairing.ErrNoPendingEnrollment)
	require.Zero(t, fixture.enrollment.completeCalls)
}

// An attempt whose window has passed is not confirmable: the manager begins
// again with a token that is still valid, or obtains a new one.
func TestConfirmRefusesAnExpiredAttempt(t *testing.T) {
	t.Parallel()

	fixture := newFixture(t)

	_, err := fixture.service.Begin(t.Context(), fixture.token)
	require.NoError(t, err)

	fixture.clock.advance(attemptTTL + time.Second)

	_, err = fixture.service.Confirm(t.Context())
	require.ErrorIs(t, err, pairing.ErrEnrollmentExpired)
	require.Zero(t, fixture.enrollment.completeCalls)
	require.Nil(t, fixture.service.Pending().Item)
}

// A pairing that appeared between begin and confirm wins: the singleton is
// decided under the lock, not by whoever asked first.
func TestConfirmRefusesWhenAPairingWasCommittedMeanwhile(t *testing.T) {
	t.Parallel()

	fixture := newFixture(t)

	_, err := fixture.service.Begin(t.Context(), fixture.token)
	require.NoError(t, err)

	fixture.repo.current = committedPairing(t)

	_, err = fixture.service.Confirm(t.Context())
	require.ErrorIs(t, err, pairing.ErrAlreadyPaired)
	require.Empty(t, fixture.repo.inserted)
	require.Empty(t, fixture.auditor.events)
	require.Nil(t, fixture.service.Pending().Item)

	// Refused BEFORE anything irreversible is spent: the Hub consumes its
	// one-time token on a completion that succeeds, and an identity signature
	// over a bundle nothing will store is a signature given away for nothing.
	require.Zero(t, fixture.enrollment.completeCalls,
		"an already paired signer must not spend the Hub's one-time token")
	require.Empty(t, fixture.identity.signed,
		"an already paired signer must not sign an enrollment challenge")
	require.Equal(t, 4, fixture.manager.calls, "the final authorized pairing check refuses the write")
}

// The schema's own uniqueness is the last word. A confirmation whose insert
// was refused by it — a race the advisory lock is meant to prevent, but which
// the constraint decides regardless — reads as the same stable conflict an
// existing pairing produces, never as a storage failure.
func TestAnInsertTheSchemaRefusesIsThePairingConflict(t *testing.T) {
	t.Parallel()

	fixture := newFixture(t)
	fixture.repo.refuseInsert = true

	_, err := fixture.service.Begin(t.Context(), fixture.token)
	require.NoError(t, err)

	_, err = fixture.service.Confirm(t.Context())
	require.ErrorIs(t, err, pairing.ErrAlreadyPaired)

	require.ErrorIs(t, err, errorz.PairingAlreadyPaired)
	require.NotErrorIs(t, err, errorz.StorageFailure,
		"a conflict the schema decided must not read as a storage fault")
	require.Empty(t, fixture.auditor.events, "a refused insert must not record a pairing")
}

// Cancel is idempotent and needs nothing to cancel: a manager pressing it
// twice, or pressing it with no attempt at all, is not an error.
func TestCancelZeroizesAndIsIdempotent(t *testing.T) {
	t.Parallel()

	fixture := newFixture(t)

	fixture.service.Cancel()

	_, err := fixture.service.Begin(t.Context(), fixture.token)
	require.NoError(t, err)
	require.NotNil(t, fixture.service.Pending().Item)

	fixture.service.Cancel()
	require.Nil(t, fixture.service.Pending().Item)

	fixture.service.Cancel()
	require.Nil(t, fixture.service.Pending().Item)

	_, err = fixture.service.Confirm(t.Context())
	require.ErrorIs(t, err, pairing.ErrNoPendingEnrollment)
}

// Closing the process-owned holder clears pending enrollment and prevents
// new attempts. Internal tests separately check the zeroized credential bytes.
func TestClosingTheHolderEndsThePendingAttempt(t *testing.T) {
	t.Parallel()

	fixture := newFixture(t)

	_, err := fixture.service.Begin(t.Context(), fixture.token)
	require.NoError(t, err)
	require.NotNil(t, fixture.service.Pending().Item)

	require.NoError(t, fixture.attempt.Close())

	require.True(t, fixture.attempt.Closed())
	require.Nil(t, fixture.service.Pending().Item)

	_, err = fixture.service.Confirm(t.Context())
	require.ErrorIs(t, err, pairing.ErrNoPendingEnrollment)
}

// The attempt lives in this process's memory and nowhere else: a fresh service
// over the same storage has nothing pending. That is what an API restart does,
// and it is why the manager re-enters the token rather than resuming.
func TestAFreshServiceHasNoPendingAttempt(t *testing.T) {
	t.Parallel()

	fixture := newFixture(t)

	_, err := fixture.service.Begin(t.Context(), fixture.token)
	require.NoError(t, err)
	require.NotNil(t, fixture.service.Pending().Item)

	// Composed over the SAME repository, so the only thing the restarted
	// process does not have is the in-memory attempt. Reassigning a fixture
	// field after construction would have left the service holding the other
	// repository, and this test would have proved nothing.
	restarted := newFixtureOver(t, fixture.repo, attemptTTL)

	require.Nil(t, restarted.service.Pending().Item)

	_, err = restarted.service.Confirm(t.Context())
	require.ErrorIs(t, err, pairing.ErrNoPendingEnrollment)
}

// Get hands the pairing's state out explicitly: the state is a typed value of
// the pairing vocabulary, not something every caller re-derives from whether
// the row pointer came back nil. The transport's status projection stopped
// making that inference when the state became explicit, so the contract it
// stands on is exactly these two shapes -- an absent singleton IS unpaired, a
// committed singleton IS paired -- and in both the state is a declared
// vocabulary member and the absence is not an error.
func TestPairingStateIsExplicit(t *testing.T) {
	t.Parallel()

	t.Run("an absent singleton is the unpaired state", func(t *testing.T) {
		t.Parallel()

		fixture := newFixture(t)

		found, err := fixture.service.Get(t.Context())
		require.NoError(t, err)
		require.Nil(t, found.Committed)
		require.Equal(t, pairing.StateUnpaired, found.State)
		require.Contains(t, pairing.StateValues(), found.State)
	})

	t.Run("a committed singleton is the paired state", func(t *testing.T) {
		t.Parallel()

		fixture := newFixture(t)
		committed := committedPairing(t)
		fixture.repo.current = committed

		found, err := fixture.service.Get(t.Context())
		require.NoError(t, err)
		require.NotNil(t, found.Committed)
		require.Equal(t, committed.HubID.UUID(), found.Committed.HubID)
		require.Equal(t, committed.Endpoint, found.Committed.Endpoint)
		require.Equal(t, pairing.StatePaired, found.State)
		require.Contains(t, pairing.StateValues(), found.State)
	})
}

// Every refusal, in every rendering a log line or a response body can take, is
// checked for the credential that produced it. %v and %+v reach the cause
// chain, JSON reaches the fields, and a token in either is a token on disk.
func TestNoPairingErrorEverCarriesTheToken(t *testing.T) {
	t.Parallel()

	hostile := mintToken(t, hostileSecret)

	cases := map[string]func(*fixture) error{
		"a Hub that refuses the token": func(f *fixture) error {
			f.enrollment.beginErr = pairing.ErrTokenRefused
			_, err := f.service.Begin(t.Context(), hostile)

			return err
		},
		"a Hub that cannot be reached": func(f *fixture) error {
			f.enrollment.beginErr = pairing.ErrHubUnavailable
			_, err := f.service.Begin(t.Context(), hostile)

			return err
		},
		"a Hub naming another relay": func(f *fixture) error {
			f.enrollment.relay = "attacker.internal:9443"
			_, err := f.service.Begin(t.Context(), hostile)

			return err
		},
		"an already paired signer": func(f *fixture) error {
			f.repo.current = committedPairing(t)
			_, err := f.service.Begin(t.Context(), hostile)

			return err
		},
		"a second different token": func(f *fixture) error {
			_, err := f.service.Begin(t.Context(), hostile)
			require.NoError(t, err)
			_, err = f.service.Begin(t.Context(), mintToken(t, secondSecret))

			return err
		},
		"a storage failure while reading the singleton": func(f *fixture) error {
			f.repo.getErr = errors.New("connection refused")
			_, err := f.service.Begin(t.Context(), hostile)

			return err
		},
		"a completion that substitutes the identity": func(state *fixture) error {
			_, err := state.service.Begin(t.Context(), hostile)
			require.NoError(t, err)

			other, _, keyErr := coreidentity.Generate(nil)
			require.NoError(t, keyErr)

			state.enrollment.completeKey = other
			_, err = state.service.Confirm(t.Context())

			return err
		},
		"a completion the Hub could not serve": func(f *fixture) error {
			_, err := f.service.Begin(t.Context(), hostile)
			require.NoError(t, err)

			f.enrollment.completeErr = pairing.ErrHubUnavailable
			_, err = f.service.Confirm(t.Context())

			return err
		},
		"a signature the custody refused": func(f *fixture) error {
			_, err := f.service.Begin(t.Context(), hostile)
			require.NoError(t, err)

			f.identity.signErr = errors.New("custody is closed")
			_, err = f.service.Confirm(t.Context())

			return err
		},
		"an audit append that failed": func(f *fixture) error {
			_, err := f.service.Begin(t.Context(), hostile)
			require.NoError(t, err)

			f.auditor.err = errors.New("the chain is unavailable")
			_, err = f.service.Confirm(t.Context())

			return err
		},
		"a malformed token": func(f *fixture) error {
			_, err := f.service.Begin(t.Context(), "vksenroll:v1:"+
				base64.RawURLEncoding.EncodeToString(mustJSON(t, "", hostileSecret)))

			return err
		},
		"a Hub answering an already closed window": func(f *fixture) error {
			f.enrollment.expiresAt = f.clock.now.Add(-time.Second)
			_, err := f.service.Begin(t.Context(), hostile)

			return err
		},
	}

	for name, run := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			fixture := newFixture(t)

			err := run(fixture)
			require.Error(t, err)
			requireNoToken(t, hostile, err)
		})
	}
}

// ── helpers ───────────────────────────────────────────────────────────────

func malformedTokens(t *testing.T) map[string]string {
	t.Helper()

	valid := mintToken(t, hostileSecret)
	body := strings.TrimPrefix(valid, "vksenroll:v1:")

	shapes := map[string]string{
		"empty":            "",
		"no prefix":        body,
		"a future version": "vksenroll:v2:" + body,
		"not base64url":    "vksenroll:v1:!!!!",
		"not JSON":         "vksenroll:v1:" + base64.RawURLEncoding.EncodeToString([]byte("nope")),
	}

	// Each endpoint refusal reaches its own parser guard in the current two-field shape.
	endpoints := map[string]string{
		"resolver URI":           "dns:///hub.internal:9443",
		"scheme":                 "grpcs://hub.internal:9443",
		"missing host":           ":9443",
		"missing port":           "hub.internal",
		"userinfo":               "user@hub.internal:9443",
		"query":                  "hub.internal:9443?x=1",
		"fragment":               "hub.internal:9443#x",
		"path":                   "hub.internal:9443/v1",
		"zero port":              "hub.internal:0",
		"out of range port":      "hub.internal:65536",
		"padded port":            "hub.internal:09443",
		"invalid bracketed host": "[not-ip]:9443",
		"extra address":          "hub.internal:9443,other:9443",
	}
	for name, endpoint := range endpoints {
		shapes[name] = "vksenroll:v1:" + base64.RawURLEncoding.EncodeToString(mustJSON(t, endpoint, hostileSecret))
	}
	shapes["old two-address token"] = "vksenroll:v1:" + base64.RawURLEncoding.EncodeToString(
		[]byte(`{"hub_url":"http://hub:8081","relay_address":"hub:9443","secret":"`+encodedSecret(hostileSecret)+`"}`),
	)
	// The secret's own shape: 43 unpadded base64url characters over 32 bytes.
	// Each of these is a credential the Hub would not have minted.
	secrets := map[string]string{
		"an empty secret":               "",
		"a secret that is not base64":   strings.Repeat("!", 43),
		"a secret of 31 bytes":          base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("a", 31))),
		"a secret of 33 bytes":          base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("a", 33))),
		"a secret encoded with padding": base64.URLEncoding.EncodeToString([]byte(hostileSecret)),
		"a secret in standard base64": base64.StdEncoding.EncodeToString(
			append([]byte{0xff, 0xfe}, []byte(hostileSecret)[2:]...),
		),
	}

	for name, secret := range secrets {
		payload, err := json.Marshal(map[string]string{
			"endpoint": testRelayAddress, "secret": secret,
		})
		require.NoError(t, err)

		shapes[name] = "vksenroll:v1:" + base64.RawURLEncoding.EncodeToString(payload)
	}

	return shapes
}

func mustJSON(t *testing.T, relayAddress, secret string) []byte {
	t.Helper()

	payload, err := json.Marshal(map[string]string{
		"endpoint": relayAddress, "secret": encodedSecret(secret),
	})
	require.NoError(t, err)

	return payload
}

func committedPairing(t *testing.T) *pairing.HubPairing {
	t.Helper()

	public, _, err := coreidentity.Generate(nil)
	require.NoError(t, err)

	return &pairing.HubPairing{
		HubID:               ids.HubID(uuid.Must(uuid.NewV7())),
		IdentityPublicKey:   public,
		IdentityFingerprint: string(public.Fingerprint()),
		Endpoint:            "already.paired:9443",
		SessionGeneration:   0,
		PairedAt:            time.Unix(1, 0).UTC(),
		CreatedAt:           time.Unix(1, 0).UTC(),
		UpdatedAt:           time.Unix(1, 0).UTC(),
	}
}

// requireNoToken renders value through every shape a log line, an error string
// or a response body can take, and fails if any of them contains the token or
// the secret inside it.
func requireNoToken(t *testing.T, token string, value any) {
	t.Helper()

	renderings := []string{
		fmt.Sprintf("%v", value),
		fmt.Sprintf("%+v", value),
		fmt.Sprintf("%#v", value),
		fmt.Sprintf("%s", value),
	}

	if err, ok := value.(error); ok {
		renderings = append(renderings, err.Error())
	}

	encoded, marshalErr := json.Marshal(value)
	if marshalErr == nil {
		renderings = append(renderings, string(encoded))
	}

	body := strings.TrimPrefix(token, "vksenroll:v1:")

	for _, rendering := range renderings {
		// An empty token is one of the malformed shapes under test, and an
		// empty needle is contained in everything; skipping it keeps the
		// assertion meaningful for every shape that is not empty.
		if token != "" {
			require.NotContains(t, rendering, token, "a rendering carried the whole token")
		}

		if body != "" {
			require.NotContains(t, rendering, body, "a rendering carried the token's payload")
		}

		require.NotContains(t, rendering, hostileSecret, "a rendering carried the secret")
		require.NotContains(t, rendering,
			base64.RawURLEncoding.EncodeToString([]byte(hostileSecret)),
			"a rendering carried the encoded secret")
	}
}

// unnamedSigner is the settings row of a signer nobody named.
type unnamedSigner struct{ err error }

func (u unnamedSigner) Get(context.Context) (*domainsettings.Settings, bool, error) {
	return nil, false, u.err
}

// An unnamed signer is refused before the token is read and before any Hub is
// contacted: naming the signer comes first, and the refusal says so.
func TestBeginRefusesAnUnnamedSignerBeforeReadingTheToken(t *testing.T) {
	t.Parallel()

	for name, token := range map[string]string{"a good token": mintToken(t, hostileSecret), "a malformed one": "junk"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			fixture := newFixtureWithRow(t, &stubRepository{}, attemptTTL, unnamedSigner{err: nil})

			_, err := fixture.service.Begin(t.Context(), token)

			require.ErrorIs(t, err, errorz.SignerNameRequired)
			require.Zero(t, fixture.enrollment.beginCalls, "an unnamed signer never reaches a Hub")
			require.Nil(t, fixture.service.Pending().Item)
		})
	}
}

// The naming rule does not hide a failure to read the settings behind the
// refusal.
func TestBeginFailsWhenTheSettingsCannotBeRead(t *testing.T) {
	t.Parallel()

	readErr := errors.New("settings read failed")
	fixture := newFixtureWithRow(t, &stubRepository{}, attemptTTL, unnamedSigner{err: readErr})

	_, err := fixture.service.Begin(t.Context(), fixture.token)

	require.ErrorIs(t, err, readErr)
	require.NotErrorIs(t, err, errorz.SignerNameRequired)
}

// Hub is the whole relationship in one read: the committed row wins over a
// pending attempt, and a pending attempt over nothing.
func TestHubAnswersTheRelationshipInOneRead(t *testing.T) {
	t.Parallel()

	fixture := newFixture(t)

	unpaired, err := fixture.service.Hub(t.Context(), fixture.service.principal)
	require.NoError(t, err)
	require.Equal(t, pairing.StateUnpaired, unpaired.State)
	require.Nil(t, unpaired.Committed)
	require.Nil(t, unpaired.Pending)

	_, err = fixture.service.Begin(t.Context(), fixture.token)
	require.NoError(t, err)

	pending, err := fixture.service.Hub(t.Context(), fixture.service.principal)
	require.NoError(t, err)
	require.Equal(t, pairing.StateUnpaired, pending.State)
	require.Nil(t, pending.Committed)
	require.NotNil(t, pending.Pending)
	require.Equal(t, fixture.hub.id.UUID(), pending.Pending.HubID)
}
