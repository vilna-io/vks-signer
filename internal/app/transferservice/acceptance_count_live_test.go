package transferservice_test

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/testutil/transfertest"
)

// acceptanceCount is party's count of acceptances of the world's account:
// how many it holds and when it ends; false when party holds no count row.
func (a accepting) acceptanceCount(t *testing.T, party *transfertest.Party) (int, time.Time, bool) {
	t.Helper()

	rows, err := party.Database.Owner.Query(t.Context(),
		"SELECT accepted, expires_at FROM account_acceptance_counts WHERE account_id = $1",
		a.world.Account.ID.UUID())
	require.NoError(t, err)

	defer rows.Close()

	if !rows.Next() {
		require.NoError(t, rows.Err())

		return 0, time.Time{}, false
	}

	var (
		accepted int
		ends     time.Time
	)

	require.NoError(t, rows.Scan(&accepted, &ends))

	return accepted, ends, true
}

// setAcceptanceCount stores, on party, a count of accepted acceptances of
// the world's account that ends at ends, past the service.
func (a accepting) setAcceptanceCount(t *testing.T, party *transfertest.Party, accepted int, ends time.Time) {
	t.Helper()

	_, err := party.Database.Owner.Exec(t.Context(), `INSERT INTO account_acceptance_counts
		(account_id, accepted, expires_at, updated_at) VALUES ($1, $2, $3, now())
		ON CONFLICT (account_id) DO UPDATE SET accepted = EXCLUDED.accepted, expires_at = EXCLUDED.expires_at`,
		a.world.Account.ID.UUID(), accepted, ends)
	require.NoError(t, err)
}

// custodianCalls counts the calls that reach signer's custodian, whatever
// they come to.
func custodianCalls(signer *countingSigner) *atomic.Int32 {
	var calls atomic.Int32

	before := signer.before
	signer.before = func(ctx context.Context) {
		calls.Add(1)

		if before != nil {
			before(ctx)
		}
	}

	return &calls
}

// The node signs at most account.MaxAcceptancesPerCount new acceptances of
// an account above key epoch 0 within one count's life. An account at key
// epoch 0 that accepted nothing above it holds no count; its first
// acceptance starts one that ends account.AcceptanceCountLifetime later.
// At the cap a draft is acceptance_limit in the first look: the custodian
// is never called, and no acceptance, count or event is stored.
func TestAnAccountTakesAtMostItsBudgetOfAcceptances(t *testing.T) {
	t.Parallel()

	t.Run("the first acceptance starts the count", func(t *testing.T) {
		t.Parallel()

		made := newAccepting(t, transfertest.LayoutTwo)
		made.recordBase(t, made.kept)

		_, _, found := made.acceptanceCount(t, made.kept)
		require.False(t, found, "an account at key epoch 0 holds a count of acceptances")

		before := time.Now()

		outcome, err := made.world.Transfers(t, made.kept).
			AcceptDraft(t.Context(), made.world.Account.ID, draftFrame(made.draft))
		require.NoError(t, err)
		requireAccepted(t, outcome, made.draft, made.kept)

		accepted, ends, found := made.acceptanceCount(t, made.kept)
		require.True(t, found, "the acceptance started no count")
		require.Equal(t, 1, accepted)
		require.WithinRange(t, ends,
			before.Add(account.AcceptanceCountLifetime-time.Minute), time.Now().Add(account.AcceptanceCountLifetime))
	})

	t.Run("one more than the cap", func(t *testing.T) {
		t.Parallel()

		made := newAccepting(t, transfertest.LayoutTwo)
		made.recordBase(t, made.kept)

		ends := time.Now().Add(time.Hour).UTC().Truncate(time.Microsecond)
		made.setAcceptanceCount(t, made.kept, account.MaxAcceptancesPerCount, ends)

		signer := newCountingSigner()
		calls := custodianCalls(signer)

		outcome, err := made.signing(t, made.kept, signer).
			AcceptDraft(t.Context(), made.world.Account.ID, draftFrame(made.draft))
		require.NoError(t, err)
		requireRefused(t, outcome, transfer.ReasonAcceptanceLimit)
		require.Zero(t, calls.Load(), "the custodian was called for a draft at the cap")
		require.Zero(t, made.storedAcceptanceOf(t, made.kept).KeyEpoch, "an acceptance at the cap was stored")
		require.Zero(t, acceptedEvents(t, made.kept))

		accepted, stored, _ := made.acceptanceCount(t, made.kept)
		require.Equal(t, account.MaxAcceptancesPerCount, accepted)
		require.True(t, ends.Equal(stored), "a refusal at the cap moved the count's end")
	})
}

// A repeat of a stored acceptance is answered from storage at the cap and
// takes nothing from the count.
func TestARepeatedDraftAtTheCapIsAnsweredFromStorage(t *testing.T) {
	t.Parallel()

	made := newAccepting(t, transfertest.LayoutTwo)
	made.recordBase(t, made.kept)

	signer := newCountingSigner()
	transfers := made.signing(t, made.kept, signer)

	first, err := transfers.AcceptDraft(t.Context(), made.world.Account.ID, draftFrame(made.draft))
	require.NoError(t, err)
	requireAccepted(t, first, made.draft, made.kept)

	made.setAcceptanceCount(t, made.kept, account.MaxAcceptancesPerCount, time.Now().Add(time.Hour))

	second, err := transfers.AcceptDraft(t.Context(), made.world.Account.ID, draftFrame(made.draft))
	require.NoError(t, err)
	require.Equal(t, first, second, "the repeat at the cap is not answered from storage")
	require.Len(t, signer.signed(), 1, "the repeat was signed again")

	accepted, _, _ := made.acceptanceCount(t, made.kept)
	require.Equal(t, account.MaxAcceptancesPerCount, accepted, "the repeat took from the count")
}

// Past its end a count counts as none: the next acceptance is taken and
// starts a count of one with an end of its own.
func TestAnAcceptanceAfterTheCountEndsStartsANewCount(t *testing.T) {
	t.Parallel()

	made := newAccepting(t, transfertest.LayoutTwo)
	made.recordBase(t, made.kept)
	made.setAcceptanceCount(t, made.kept, account.MaxAcceptancesPerCount, time.Now().Add(-time.Second))

	before := time.Now()

	outcome, err := made.world.Transfers(t, made.kept).
		AcceptDraft(t.Context(), made.world.Account.ID, draftFrame(made.draft))
	require.NoError(t, err)
	requireAccepted(t, outcome, made.draft, made.kept)

	accepted, ends, _ := made.acceptanceCount(t, made.kept)
	require.Equal(t, 1, accepted, "the acceptance did not start a new count")
	require.True(t, ends.After(before.Add(account.AcceptanceCountLifetime-time.Minute)),
		"the new count does not run its own life")
}

// The acceptance's unit judges the count again under its locks: a count
// that reached the cap while the acceptance was signed refuses it there,
// the signature answered to no one and nothing stored. Two drafts of the
// epoch delivered at once one below the cap give one acceptance and one
// taken count.
//
//nolint:tparallel // the subtests run in turn on this test's databases: a test holding a throwaway database does not wait for parallel subtests (pgtest's slots).
func TestTheUnitJudgesTheCountAgain(t *testing.T) {
	t.Parallel()

	made := newAccepting(t, transfertest.LayoutTwo)
	below := account.MaxAcceptancesPerCount - 1

	//nolint:paralleltest // the subtests run in turn; see above.
	t.Run("the count reached the cap meanwhile", func(t *testing.T) {
		party := made.kept
		made.recordBase(t, party)
		made.setAcceptanceCount(t, party, below, time.Now().Add(time.Hour))

		signer := newCountingSigner()
		signer.before = func(context.Context) {
			made.setAcceptanceCount(t, party, account.MaxAcceptancesPerCount, time.Now().Add(time.Hour))
		}

		outcome, err := made.signing(t, party, signer).
			AcceptDraft(t.Context(), made.world.Account.ID, draftFrame(made.draft))
		require.NoError(t, err)
		requireRefused(t, outcome, transfer.ReasonAcceptanceLimit)
		require.Len(t, signer.signed(), 1, "the acceptance was not signed before the unit")
		require.Zero(t, made.storedAcceptanceOf(t, party).KeyEpoch, "an acceptance past the cap was stored")
		require.Zero(t, acceptedEvents(t, party))
	})

	//nolint:paralleltest // the subtests run in turn; see above.
	t.Run("two drafts at once", func(t *testing.T) {
		party := made.restoration.Kept[1]
		made.recordBase(t, party)
		made.setAcceptanceCount(t, party, below, time.Now().Add(time.Hour))

		var arrived sync.WaitGroup

		arrived.Add(2)

		signer := newCountingSigner()
		signer.before = func(context.Context) {
			arrived.Done()
			arrived.Wait()
		}
		transfers := made.signing(t, party, signer)

		outcomes := make([]transfer.Outcome, 2)
		errs := make([]error, 2)

		var done sync.WaitGroup

		for i, draft := range []*artifacts.AccountCertificate{made.draft, made.otherDraft()} {
			done.Go(func() {
				outcomes[i], errs[i] = transfers.AcceptDraft(t.Context(), made.world.Account.ID, draftFrame(draft))
			})
		}

		done.Wait()
		require.NoError(t, errors.Join(errs...))
		require.Len(t, signer.signed(), 2, "both drafts were not signed")

		answered := 0

		for _, outcome := range outcomes {
			if outcome.Acceptance != nil {
				answered++

				continue
			}

			require.NotNil(t, outcome.Refusal, "a draft was left unanswered")
		}

		require.Equal(t, 1, answered, "both drafts or neither were answered with an acceptance")
		require.Equal(t, 1, acceptedEvents(t, party))

		accepted, _, _ := made.acceptanceCount(t, party)
		require.Equal(t, account.MaxAcceptancesPerCount, accepted, "the count does not hold the one acceptance")
	})
}
