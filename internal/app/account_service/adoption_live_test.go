package account_service_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/canonical"

	accountservice "github.com/vilna-io/vks-signer/internal/app/account_service"
	auditservice "github.com/vilna-io/vks-signer/internal/app/audit_service"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
)

// The same announcement twice adopts one attempt and writes one audit event.
// A Hub reconciliation pass must not grow the evidence chain.
func TestAdoptingTheSameAttemptTwiceWritesOneRowAndOneEvent(t *testing.T) {
	t.Parallel()

	live := newLiveCeremonies(t)
	seeded := live.seedAccount(t)
	before := live.auditEvents(t)

	adoption := live.adoption(seeded, ids.AttemptIDFromUUID(uuid.Must(uuid.NewV7())), account.AttemptKindDKG)

	first, err := live.ceremonies.Adopt(t.Context(), adoption)
	require.NoError(t, err)

	second, err := live.ceremonies.Adopt(t.Context(), adoption)
	require.NoError(t, err)

	require.Equal(t, first.AttemptID, second.AttemptID)
	require.Equal(t, before+1, live.auditEvents(t), "a re-announced attempt grew the audit chain")
}

// One attempt identifier reused for different work is the Hub contradicting
// itself, and it is refused rather than overwriting the row.
func TestAdoptingOneIdentifierForDifferentWorkIsRefused(t *testing.T) {
	t.Parallel()

	live := newLiveCeremonies(t)
	seeded := live.seedAccount(t)

	id := ids.AttemptIDFromUUID(uuid.Must(uuid.NewV7()))
	adoption := live.adoption(seeded, id, account.AttemptKindDKG)

	_, err := live.ceremonies.Adopt(t.Context(), adoption)
	require.NoError(t, err)

	drifted := adoption
	drifted.RequestBytes = append(append([]byte(nil), adoption.RequestBytes...), 0x00)
	drifted.RequestHash = canonical.HashString(canonical.DomainAccountManifest, drifted.RequestBytes)

	_, err = live.ceremonies.Adopt(t.Context(), drifted)
	require.ErrorIs(t, err, account.ErrAttemptConflict)

	stored, err := live.ceremonies.Attempt(t.Context(), id)
	require.NoError(t, err)
	require.Equal(t, adoption.RequestBytes, stored.RequestBytes,
		"the conflicting adoption overwrote the stored request")
}

// The Hub restamps a deadline on every reconciliation pass and extends it as
// an attempt makes progress. A re-adoption carrying a different deadline is
// the same attempt, not a contradiction.
func TestAdoptingTheSameAttemptWithARestampedDeadlineIsNotAConflict(t *testing.T) {
	t.Parallel()

	live := newLiveCeremonies(t)
	seeded := live.seedAccount(t)

	id := ids.AttemptIDFromUUID(uuid.Must(uuid.NewV7()))
	adoption := live.adoption(seeded, id, account.AttemptKindDKG)

	_, err := live.ceremonies.Adopt(t.Context(), adoption)
	require.NoError(t, err)

	extended := adoption
	extended.ExpiresAt = adoption.ExpiresAt.Add(time.Hour)

	_, err = live.ceremonies.Adopt(t.Context(), extended)
	require.NoError(t, err, "a restamped deadline was read as a contradiction")
}

// A fresh attempt identifier is allowed only after the previous attempt ends
// with a reason that permits replacement.
func TestAFreshIdentifierFollowsOnlyAReplaceableAttempt(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		arrange func(*testing.T, *liveCeremonies, seededAccount, ids.AttemptID)
		adopted bool
		// stillLive separates a refusal that ends by itself from one that is
		// permanent: only the first may be retried by the Hub, and the worker
		// picks the protocol code by exactly this sentinel.
		stillLive bool
	}{
		"a live attempt of the same kind": {
			arrange:   func(*testing.T, *liveCeremonies, seededAccount, ids.AttemptID) {},
			adopted:   false,
			stillLive: true,
		},
		"an attempt that simply succeeded": {
			arrange: func(t *testing.T, live *liveCeremonies, _ seededAccount, id ids.AttemptID) {
				t.Helper()

				_, err := live.ceremonies.Succeed(t.Context(), accountservice.Outcome{
					AttemptID: id,
					Response: artifact.Response{
						Canonical: []byte("attestation"), IdentitySignature: []byte("signature"),
						QuorumSignature: nil,
					},
					Material:   nil,
					EpochState: account.EpochStateAttested,
					AuditEvent: audit.EventDKGAttestationEmitted,
				})
				require.NoError(t, err)
			},
			adopted:   false,
			stillLive: false,
		},
		"an attempt whose native state was lost": {
			arrange: func(t *testing.T, live *liveCeremonies, _ seededAccount, _ ids.AttemptID) {
				t.Helper()
				require.NoError(t, live.ceremonies.ReconcileNativeState(t.Context()))
			},
			adopted:   true,
			stillLive: false,
		},
		"an attempt whose deadline passed": {
			arrange: func(t *testing.T, live *liveCeremonies, _ seededAccount, id ids.AttemptID) {
				t.Helper()
				recorded, err := live.ceremonies.Fail(
					t.Context(), id, account.AttemptStateExpired, account.ReasonAttemptExpired)
				require.NoError(t, err)
				require.True(t, recorded)
			},
			adopted:   true,
			stillLive: false,
		},
	}

	for name, want := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			live := newLiveCeremonies(t)
			seeded := live.seedAccount(t)

			first := live.seedAttempt(t, seeded, account.AttemptKindDKG, account.AttemptStateRunning)
			want.arrange(t, live, seeded, first)

			fresh := ids.AttemptIDFromUUID(uuid.Must(uuid.NewV7()))

			_, err := live.ceremonies.Adopt(t.Context(), live.adoption(seeded, fresh, account.AttemptKindDKG))

			if want.adopted {
				require.NoError(t, err, "a replacement the Hub is entitled to mint was refused")

				return
			}

			require.ErrorIs(t, err, account.ErrAttemptNotRemintable)

			if want.stillLive {
				require.ErrorIs(t, err, account.ErrAttemptStillLive,
					"a sibling that ends by itself was reported as a permanent refusal")
			} else {
				require.NotErrorIs(t, err, account.ErrAttemptStillLive,
					"a permanent refusal was reported as one the Hub may retry")
			}

			stored, readErr := live.ceremonies.Attempt(t.Context(), fresh)
			require.NoError(t, readErr)
			require.Nil(t, stored, "a refused replacement was adopted anyway")
		})
	}
}

// An epoch legitimately runs one activation self-test per minimal quorum, so a
// finished one must not block the next quorum's — the rule that blocks a
// second DKG is about DKG, and applying it everywhere would stop activation
// after the first quorum.
func TestAFinishedActivationDoesNotBlockTheNextQuorum(t *testing.T) {
	t.Parallel()

	live := newLiveCeremonies(t)
	seeded := live.seedAccount(t)

	first := live.seedAttempt(t, seeded, account.AttemptKindActivation, account.AttemptStateRunning)

	_, err := live.ceremonies.Succeed(t.Context(), accountservice.Outcome{
		AttemptID: first,
		Response: artifact.Response{
			Canonical: []byte("attestation"), IdentitySignature: []byte("signature"), QuorumSignature: nil,
		},
		Material: nil, EpochState: account.EpochStateSelfTested, AuditEvent: audit.EventActivationSigned,
	})
	require.NoError(t, err)

	second := ids.AttemptIDFromUUID(uuid.Must(uuid.NewV7()))

	_, err = live.ceremonies.Adopt(t.Context(), live.adoption(seeded, second, account.AttemptKindActivation))
	require.NoError(t, err, "the second minimal quorum's self-test was refused")
}

// Two fresh identifiers racing for one account epoch: exactly one is adopted.
// Distinct identifiers are distinct control keys and can occupy both strands,
// which is how one share would otherwise be used by two native runs at once.
func TestTwoFreshIdentifiersRacingForOneEpochLeaveOneWinner(t *testing.T) {
	t.Parallel()

	live := newLiveCeremonies(t)
	seeded := live.seedAccount(t)

	left := ids.AttemptIDFromUUID(uuid.Must(uuid.NewV7()))
	right := ids.AttemptIDFromUUID(uuid.Must(uuid.NewV7()))

	outcomes := make(chan error, 2)
	start := make(chan struct{})

	for _, id := range []ids.AttemptID{left, right} {
		go func() {
			<-start

			_, err := live.ceremonies.Adopt(context.WithoutCancel(t.Context()),
				live.adoption(seeded, id, account.AttemptKindDKG))
			outcomes <- err
		}()
	}

	close(start)

	var adopted int

	for range 2 {
		if <-outcomes == nil {
			adopted++
		}
	}

	require.Equal(t, 1, adopted, "two identifiers were adopted for one account epoch")
}

type lockOrderKey struct{}

type lockOrderAccounts struct {
	*postgres.AccountRepo

	adoptionLocked chan struct{}
	adoptionOnce   sync.Once
}

func (a *lockOrderAccounts) GetLockByAccountID(
	ctx context.Context,
	accountID ids.AccountID,
) (*account.Account, error) {
	locked, err := a.AccountRepo.GetLockByAccountID(ctx, accountID)
	if err == nil && ctx.Value(lockOrderKey{}) == lockOrderAdopt {
		a.adoptionOnce.Do(func() { close(a.adoptionLocked) })
	}

	return locked, err
}

type lockOrderAttempts struct {
	*postgres.CeremonyAttemptRepo

	outcomeLocked chan struct{}
	release       chan struct{}
	outcomeOnce   sync.Once
}

func (a *lockOrderAttempts) GetLockByAttemptID(
	ctx context.Context,
	attemptID ids.AttemptID,
) (*account.Attempt, error) {
	locked, err := a.CeremonyAttemptRepo.GetLockByAttemptID(ctx, attemptID)
	if err == nil && ctx.Value(lockOrderKey{}) == lockOrderOutcome {
		a.outcomeOnce.Do(func() { close(a.outcomeLocked) })
		<-a.release
	}

	return locked, err
}

// Two real transactions are deliberately released from opposite doors. The
// outcome must already hold the account before its attempt is exposed at the
// barrier; otherwise adoption can hold the account while waiting for that
// attempt and PostgreSQL sees the old account↔attempt cycle.
func TestReplacementAdoptionAndLateOutcomeUseAccountThenAttemptOrder(t *testing.T) {
	t.Parallel()

	live := newLiveCeremonies(t)
	seeded := live.seedAccount(t)
	overdue := live.seedAttemptExpiring(t, seeded, liveNow().Add(-time.Minute))

	accountLocked := make(chan struct{})
	attemptLocked := make(chan struct{})
	releaseOutcome := make(chan struct{})
	accounts := &lockOrderAccounts{
		AccountRepo:    postgres.NewAccountRepo(live.handle),
		adoptionLocked: accountLocked,
	}
	attempts := &lockOrderAttempts{
		CeremonyAttemptRepo: postgres.NewCeremonyAttemptRepo(live.handle),
		outcomeLocked:       attemptLocked,
		release:             releaseOutcome,
	}
	auditor := auditservice.New(
		live.manager, postgres.NewAuditEventRepo(live.handle), live.identity,
		auditservice.NewRespMapper())
	ceremonies := accountservice.NewCeremonies(accountservice.CeremoniesDependencies{
		Manager:      live.manager,
		Accounts:     accounts,
		Epochs:       postgres.NewEpochRepo(live.handle),
		Attempts:     attempts,
		Materials:    postgres.NewMaterialRepo(live.handle),
		Certificates: postgres.NewCertificateRepo(live.handle),
		Auditor:      auditor,
		Identity:     live.identity,
		Now:          liveNow,
	})

	outcomeDone := make(chan error, 1)
	go func() {
		_, err := ceremonies.Succeed(
			context.WithValue(context.WithoutCancel(t.Context()), lockOrderKey{}, lockOrderOutcome),
			accountservice.Outcome{
				AttemptID: overdue,
				Response: artifact.Response{
					Canonical: []byte("late attestation"), IdentitySignature: []byte("signature"),
				},
				EpochState: account.EpochStateAttested,
				AuditEvent: audit.EventDKGAttestationEmitted,
			},
		)
		outcomeDone <- err
	}()

	select {
	case <-attemptLocked:
	case <-time.After(5 * time.Second):
		close(releaseOutcome)
		t.Fatal("the outcome never acquired its attempt lock")
	}

	adoptDone := make(chan error, 1)
	go func() {
		fresh := ids.AttemptIDFromUUID(uuid.Must(uuid.NewV7()))
		adoption := live.adoption(seeded, fresh, account.AttemptKindDKG)
		adoption.ParentExpiry = liveNow().Add(time.Hour)
		_, err := ceremonies.Adopt(
			context.WithValue(context.WithoutCancel(t.Context()), lockOrderKey{}, lockOrderAdopt),
			adoption,
		)
		adoptDone <- err
	}()

	inverted := false
	select {
	case <-accountLocked:
		inverted = true
	case <-time.After(250 * time.Millisecond):
	}
	close(releaseOutcome)

	var outcomeErr, adoptErr error
	select {
	case outcomeErr = <-outcomeDone:
	case <-time.After(5 * time.Second):
		t.Fatal("the late outcome transaction did not finish")
	}
	select {
	case adoptErr = <-adoptDone:
	case <-time.After(5 * time.Second):
		t.Fatal("the replacement adoption transaction did not finish")
	}

	require.False(t, inverted, "adoption locked the account while the outcome held only the attempt")
	require.NoError(t, outcomeErr)
	require.NotErrorIs(t, adoptErr, errorz.StorageFailure)
}

// The lease itself, without a race: a second LIVE attempt of the same kind for
// one epoch is refused by the database, whatever the application above it
// decided.
//
// The concurrency test proves the same rule under two goroutines, but only
// when they interleave the way it hopes; this one proves the mechanism those
// two rely on, deterministically.
func TestTheDatabaseAdmitsOneLiveAttemptPerEpochAndKind(t *testing.T) {
	t.Parallel()

	live := newLiveCeremonies(t)
	seeded := live.seedAccount(t)
	attempts := postgres.NewCeremonyAttemptRepo(live.handle)

	first := live.seedAttempt(t, seeded, account.AttemptKindDKG, account.AttemptStateRunning)

	// A second identifier, inserted straight past the application's own check.
	second := attemptRowFor(live.adoption(seeded,
		ids.AttemptIDFromUUID(uuid.Must(uuid.NewV7())), account.AttemptKindDKG))

	insertErr := live.manager.Do(t.Context(), func(ctx context.Context) error {
		_, err := attempts.Insert(ctx, second)

		return err
	})
	require.Error(t, insertErr, "the database admitted a second live attempt for one account epoch")

	stored, err := live.ceremonies.Attempt(t.Context(), first)
	require.NoError(t, err)
	require.Equal(t, account.AttemptStateRunning, stored.State, "the refused insert moved the live attempt")
}

// A Hub that reuses one attempt identifier for different work must not admit
// an account on its way to being refused: the conflict is settled before the
// foundation is even looked up, and the whole call is one transaction, so a
// refusal leaves no trace at all.
func TestAConflictingStartPreparesNothing(t *testing.T) {
	t.Parallel()

	live := newLiveCeremonies(t)

	stranger := ids.AccountIDFromUUID(uuid.Must(uuid.NewV7()))
	existing := live.seedAccount(t)

	attemptID := ids.AttemptIDFromUUID(uuid.Must(uuid.NewV7()))
	_, err := live.ceremonies.Adopt(t.Context(), live.adoption(existing, attemptID, account.AttemptKindDKG))
	require.NoError(t, err)

	// The same identifier, announced for an account this signer never
	// admitted. The conflict is what must answer: had the foundation check
	// run first, the refusal would carry the missing account instead.
	_, err = live.admissions.Start(t.Context(),
		accountservice.Foundation{AccountID: stranger, Manifest: liveManifest(stranger)},
		live.adoption(seededAccount{accountID: stranger}, attemptID, account.AttemptKindDKG))
	require.ErrorIs(t, err, account.ErrAttemptConflict)

	stored, err := postgres.NewAccountRepo(live.handle).GetByAccountID(t.Context(), stranger)
	require.NoError(t, err)
	require.Nil(t, stored, "a refused ceremony admitted this signer's account anyway")
}

// The Hub expires an overdue attempt on its own sweep and mints a
// replacement; this signer has no sweeper, so its row only learns of the
// deadline when a control for that same identifier arrives after it. A brief
// disconnect is enough to miss those, and the replacement would then be
// refused with a code the Hub reads as "may not remint" — the quorum
// uncovered for good.
//
// The row catches up instead: a sibling past the deadline BOTH SIDES agreed on
// is materialised as terminal and the replacement is adopted.
func TestAFreshIdentifierExpiresASiblingWhoseDeadlineHasPassed(t *testing.T) {
	t.Parallel()

	live := newLiveCeremonies(t)
	seeded := live.seedAccount(t)

	overdue := live.seedAttemptExpiring(t, seeded, liveNow().Add(-time.Minute))
	before := live.auditEvents(t)

	fresh := ids.AttemptIDFromUUID(uuid.Must(uuid.NewV7()))

	adopted, err := live.ceremonies.Adopt(t.Context(), live.adoption(seeded, fresh, account.AttemptKindDKG))
	require.NoError(t, err, "the Hub's own replacement for an overdue attempt was refused")
	require.Equal(t, fresh, adopted.AttemptID)

	stale, err := live.ceremonies.Attempt(t.Context(), overdue)
	require.NoError(t, err)
	require.Equal(t, account.AttemptStateExpired, stale.State, "the overdue sibling was left live")
	require.Equal(t, account.ReasonAttemptExpired, *stale.ErrorCode)

	// One event for the expiry, one for the adoption.
	require.Equal(t, before+2, live.auditEvents(t),
		"the expiry and the adoption did not each record exactly one event")
}

// A sibling still inside its window is not expired and still refuses: the rule
// is the deadline, not the wish for one.
func TestAFreshIdentifierStillRefusesASiblingInsideItsWindow(t *testing.T) {
	t.Parallel()

	live := newLiveCeremonies(t)
	seeded := live.seedAccount(t)

	running := live.seedAttemptExpiring(t, seeded, liveNow().Add(time.Hour))
	fresh := ids.AttemptIDFromUUID(uuid.Must(uuid.NewV7()))

	_, err := live.ceremonies.Adopt(t.Context(), live.adoption(seeded, fresh, account.AttemptKindDKG))
	require.ErrorIs(t, err, account.ErrAttemptNotRemintable)

	stale, err := live.ceremonies.Attempt(t.Context(), running)
	require.NoError(t, err)
	require.Equal(t, account.AttemptStateRunning, stale.State,
		"a sibling inside its own window was expired anyway")

	adopted, err := live.ceremonies.Attempt(t.Context(), fresh)
	require.NoError(t, err)
	require.Nil(t, adopted, "a refused replacement was adopted")
}

// A sibling whose ROW is overdue but whose handler is still running under a
// deadline the Hub extended is not expired by a fresh identifier.
//
// The extension lives only in the runtime's control lane until the strand
// holding it commits something: the Hub restamps as an attempt makes progress,
// and the row is written once, at adoption. So a lazy expiry
// that judged by the row alone would kill a live native computation that had
// just been told to keep going — and would then adopt a replacement beside the
// share it was still using.
func TestAFreshIdentifierLeavesASiblingTheRuntimeStillHoldsOpen(t *testing.T) {
	t.Parallel()

	live := newLiveCeremonies(t)
	seeded := live.seedAccount(t)

	extended := live.seedAttemptExpiring(t, seeded, liveNow().Add(-time.Minute))
	fresh := ids.AttemptIDFromUUID(uuid.Must(uuid.NewV7()))

	adoption := live.adoption(seeded, fresh, account.AttemptKindDKG)
	// The invitation's window, which the caller must supply beside any
	// announcement: without it the domain refuses rather than uncapping.
	adoption.ParentExpiry = liveNow().Add(2 * time.Hour)
	adoption.LiveDeadline = func(asked ids.AttemptID) (int64, bool) {
		if asked != extended {
			return 0, false
		}

		return liveNow().Add(time.Hour).UnixMilli(), true
	}

	_, err := live.ceremonies.Adopt(t.Context(), adoption)
	require.ErrorIs(t, err, account.ErrAttemptNotRemintable,
		"a replacement was adopted beside a sibling the runtime still holds open")

	held, err := live.ceremonies.Attempt(t.Context(), extended)
	require.NoError(t, err)
	require.Equal(t, account.AttemptStateRunning, held.State,
		"a sibling running under an extension was expired from its stale row")
	require.Nil(t, held.ErrorCode)
}

// A live deadline BEYOND the immutable parent does not save an overdue
// sibling: the cap is the parent's own window.
//
// The Hub restamps and extends as an attempt makes progress, and this signer
// honours that — up to the invitation the attempt runs under. Past it the
// extension is the Hub contradicting the workflow window it set itself, and
// honouring it would leave the epoch's key generation stuck behind an attempt
// nothing can replace until the invitation expires anyway.
func TestAFreshIdentifierExpiresASiblingHeldOpenPastItsParentWindow(t *testing.T) {
	t.Parallel()

	live := newLiveCeremonies(t)
	seeded := live.seedAccount(t)

	overdue := live.seedAttemptExpiring(t, seeded, liveNow().Add(-time.Minute))
	fresh := ids.AttemptIDFromUUID(uuid.Must(uuid.NewV7()))

	adoption := live.adoption(seeded, fresh, account.AttemptKindDKG)
	// The parent window closed a second ago; the Hub says the attempt has
	// another hour.
	adoption.ParentExpiry = liveNow().Add(-time.Second)
	adoption.LiveDeadline = func(ids.AttemptID) (int64, bool) {
		return liveNow().Add(time.Hour).UnixMilli(), true
	}

	adopted, err := live.ceremonies.Adopt(t.Context(), adoption)
	require.NoError(t, err, "a replacement was refused under an extension the parent window forbids")
	require.Equal(t, fresh, adopted.AttemptID)

	stale, err := live.ceremonies.Attempt(t.Context(), overdue)
	require.NoError(t, err)
	require.Equal(t, account.AttemptStateExpired, stale.State,
		"an extension past the parent window kept an overdue sibling alive")
	require.Equal(t, account.ReasonAttemptExpired, *stale.ErrorCode)
}

// An adoption that announces a deadline with NO parent window is refused
// rather than obeyed.
//
// The field is optional in the struct and cannot be made otherwise there, so
// the domain refuses the combination instead: a live deadline with nothing to
// cap it is a caller that forgot the window, and obeying it would hold an
// attempt open past the invitation it runs under — silently, because an
// uncapped extension looks exactly like a legitimate one.
func TestAnAnnouncedDeadlineWithNoParentWindowIsRefused(t *testing.T) {
	t.Parallel()

	live := newLiveCeremonies(t)
	seeded := live.seedAccount(t)

	sibling := live.seedAttemptExpiring(t, seeded, liveNow().Add(-time.Minute))
	fresh := ids.AttemptIDFromUUID(uuid.Must(uuid.NewV7()))

	adoption := live.adoption(seeded, fresh, account.AttemptKindDKG)
	adoption.LiveDeadline = func(ids.AttemptID) (int64, bool) {
		return liveNow().Add(time.Hour).UnixMilli(), true
	}
	// ParentExpiry deliberately left zero.

	_, err := live.ceremonies.Adopt(t.Context(), adoption)
	require.ErrorIs(t, err, account.ErrUncappedDeadline,
		"an announcement with nothing to cap it was honoured")

	stale, err := live.ceremonies.Attempt(t.Context(), sibling)
	require.NoError(t, err)
	require.Equal(t, account.AttemptStateRunning, stale.State,
		"the refused adoption moved a row on its way out")
}

func TestAdoptRefusesTerminatedAccount(t *testing.T) {
	t.Parallel()

	t.Run("new attempt through Ceremonies.Adopt", func(t *testing.T) {
		t.Parallel()

		live := newLiveCeremonies(t)
		seeded := live.seedAccount(t)
		_, err := closeLiveService(live).Close(
			t.Context(), seeded.accountID, seeded.manifest.Hash(), "aborted")
		require.NoError(t, err)

		attemptID := ids.AttemptIDFromUUID(uuid.Must(uuid.NewV7()))
		_, err = live.ceremonies.Adopt(t.Context(), live.adoption(seeded, attemptID, account.AttemptKindDKG))
		require.ErrorIs(t, err, errorz.AccountStateInvalid)

		stored, readErr := live.ceremonies.Attempt(t.Context(), attemptID)
		require.NoError(t, readErr)
		require.Nil(t, stored, "a terminated account adopted a new attempt")
	})

	t.Run("stored attempt through Ceremonies.Adopt", func(t *testing.T) {
		t.Parallel()

		live := newLiveCeremonies(t)
		seeded := live.seedAccount(t)
		attemptID := live.seedAttempt(t, seeded, account.AttemptKindActivation, account.AttemptStatePending)
		_, err := closeLiveService(live).Close(
			t.Context(), seeded.accountID, seeded.manifest.Hash(), "aborted")
		require.NoError(t, err)

		_, err = live.ceremonies.Adopt(
			t.Context(), live.adoption(seeded, attemptID, account.AttemptKindActivation))
		require.ErrorIs(t, err, errorz.AccountStateInvalid)
	})

	t.Run("account manifest through Admissions.Start", func(t *testing.T) {
		t.Parallel()

		live := newLiveCeremonies(t)
		seeded := live.seedAccount(t)
		_, err := closeLiveService(live).Close(
			t.Context(), seeded.accountID, seeded.manifest.Hash(), "aborted")
		require.NoError(t, err)

		attemptID := ids.AttemptIDFromUUID(uuid.Must(uuid.NewV7()))
		_, err = live.admissions.Start(
			t.Context(),
			accountservice.Foundation{AccountID: seeded.accountID, Manifest: seeded.manifest},
			live.adoption(seeded, attemptID, account.AttemptKindDKG),
		)
		require.ErrorIs(t, err, errorz.AccountStateInvalid)

		stored, readErr := live.ceremonies.Attempt(t.Context(), attemptID)
		require.NoError(t, readErr)
		require.Nil(t, stored, "a terminated foundation adopted an attempt")
	})
}
