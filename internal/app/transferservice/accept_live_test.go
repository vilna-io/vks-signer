package transferservice_test

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/app/transferservice"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/backuptest"
	"github.com/vilna-io/vks-signer/internal/testutil/transfertest"
)

// accepting is a restored try every holder of its target attested and every
// minimal quorum self-tested, and the honest draft of the certificate that
// continues the account with it: kept is a holder that keeps its seat, and
// restoration.New the seat's new holder, which holds the base as history.
type accepting struct {
	world       *transfertest.World
	restoration transfertest.Restoration
	tested      transfertest.Tested
	draft       *artifacts.AccountCertificate
	kept        *transfertest.Party
}

func newAccepting(t *testing.T, layout transfertest.Layout) accepting {
	t.Helper()

	world := transfertest.NewWorld(t, backuptest.AnyTwo, layout)
	restoration := world.RestoreSeat(t, world.Parties[len(world.Parties)-1])
	tested := world.Test(t, restoration)

	return accepting{
		world: world, restoration: restoration, tested: tested, draft: world.Draft(t, tested),
		kept: restoration.Kept[0],
	}
}

// recordBase keeps the try's base as party's history, as the certificate
// door hands it over.
func (a accepting) recordBase(t *testing.T, party *transfertest.Party) {
	t.Helper()

	require.NoError(t, a.world.Transfers(t, party).RecordHeld(t.Context(), a.world.Account.ID,
		*transfertest.CertificateFrame(a.world.Account.Certificate)))
}

// draftFrame is the frame the hub announces draft in: its canonical bytes
// and no acceptance.
func draftFrame(draft *artifacts.AccountCertificate) pairing.CertificateFrame {
	return pairing.CertificateFrame{Canonical: draft.Canonical(), Acceptances: nil}
}

// countingSigner counts the acceptances signed through it and keeps each
// signature it returned.
type countingSigner struct {
	transferservice.Signer

	mu         sync.Mutex
	signatures [][]byte
	before     func(ctx context.Context)
}

func (s *countingSigner) SignCertificateAcceptance(
	ctx context.Context, value domainsigner.CertificateAcceptanceCanonical,
) ([]byte, error) {
	if s.before != nil {
		s.before(ctx)
	}

	signature, err := s.Signer.SignCertificateAcceptance(ctx, value)
	if err == nil {
		s.mu.Lock()
		s.signatures = append(s.signatures, signature)
		s.mu.Unlock()
	}

	return signature, err
}

func (s *countingSigner) signed() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()

	return append([][]byte(nil), s.signatures...)
}

// signing composes party's transfers with its signer counted by signer.
func (a accepting) signing(t *testing.T, party *transfertest.Party, signer *countingSigner) *transferservice.Transfers {
	t.Helper()

	params := a.world.TransfersParams(t, party)
	signer.Signer = params.Signer
	params.Signer = signer

	return transfertest.Compose(t, params)
}

func newCountingSigner() *countingSigner {
	return &countingSigner{Signer: nil, mu: sync.Mutex{}, signatures: nil, before: nil}
}

// requireAccepted checks that outcome answers an acceptance of draft by
// party, signed with party's identity.
func requireAccepted(
	t *testing.T, outcome transfer.Outcome, draft *artifacts.AccountCertificate, party *transfertest.Party,
) {
	t.Helper()

	require.Nil(t, outcome.Refusal, "the draft was refused")
	require.Empty(t, outcome.Silent, "the draft was left unanswered")
	require.NotNil(t, outcome.Acceptance, "the draft was answered with no acceptance")

	signed, err := artifact.Decode(outcome.Acceptance)
	require.NoError(t, err)

	acceptance, err := artifacts.DecodeCertificateAcceptance(signed.Canonical)
	require.NoError(t, err)

	acceptance.IdentitySignature = signed.IdentitySignature
	require.NoError(t, acceptance.Verify(party.Identity.IdentityPublicKey), "the acceptance is not the node's")
	require.Equal(t, party.ID.UUID(), acceptance.SignerID)
	require.Equal(t, draft.AccountID, acceptance.AccountID)
	require.Equal(t, draft.AccountManifestHash, acceptance.AccountManifestHash)
	require.Equal(t, draft.KeyEpoch, acceptance.KeyEpoch)
	require.Equal(t, draft.Hash(), acceptance.CertificateHash)
}

// storedAcceptanceOf is party's acceptance row of the world's account.
func (a accepting) storedAcceptanceOf(t *testing.T, party *transfertest.Party) *account.Acceptance {
	t.Helper()

	stored, found, err := postgres.NewAcceptanceRepo(party.Owner).Get(t.Context(), a.world.Account.ID)
	require.NoError(t, err)
	require.True(t, found, "party %s holds no acceptance row", party.ID)

	return stored
}

// acceptedEvents counts party's transfer_certificate_accepted events.
func acceptedEvents(t *testing.T, party *transfertest.Party) int {
	t.Helper()

	return count(t, party, "SELECT count(*) FROM audit_events WHERE event_type = 'transfer_certificate_accepted'")
}

// stateRows counts the rows of party that hold an account's state.
func stateRows(t *testing.T, party *transfertest.Party) [3]int {
	t.Helper()

	return [3]int{
		count(t, party, "SELECT count(*) FROM account_certificates"),
		count(t, party, "SELECT count(*) FROM account_epochs"),
		count(t, party, "SELECT count(*) FROM key_material"),
	}
}

// A holder that keeps its seat accepts the draft of its try once it holds
// the try's base as history: the answer is its own acceptance of the
// draft's hash at the draft's key epoch, the acceptance row is raised to it
// with those bytes, one event is filed under the account in the vault, and
// no row of the account's state is written.
func TestAKeptHolderAcceptsTheDraftOfItsTry(t *testing.T) {
	t.Parallel()

	for name, layout := range map[string]transfertest.Layout{
		"a second-layout base": transfertest.LayoutTwo, "a first-layout base": transfertest.LayoutOne,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			made := newAccepting(t, layout)
			made.recordBase(t, made.kept)
			before := stateRows(t, made.kept)

			outcome, err := made.world.Transfers(t, made.kept).
				AcceptDraft(t.Context(), made.world.Account.ID, draftFrame(made.draft))
			require.NoError(t, err)
			requireAccepted(t, outcome, made.draft, made.kept)

			stored := made.storedAcceptanceOf(t, made.kept)
			require.Equal(t, made.draft.KeyEpoch, stored.KeyEpoch)
			require.Equal(t, made.draft.Hash(), stored.CertificateHash)
			require.Equal(t, outcome.Acceptance, stored.Bytes)

			require.Equal(t, 1, count(t, made.kept, `SELECT count(*) FROM audit_events
				WHERE event_type = 'transfer_certificate_accepted' AND vault_id = $1 AND account_id = $2`,
				made.world.VaultID().UUID(), made.world.Account.ID.UUID()))
			require.Equal(t, before, stateRows(t, made.kept), "an acceptance wrote a row of the account's state")
		})
	}
}

// The seat's new holder accepts the draft without an account row: the
// acceptance row exists alone, the restored share is detached from the try,
// and the event is filed under the vault.
func TestTheNewHoldersShareIsDetachedWithItsAcceptance(t *testing.T) {
	t.Parallel()

	made := newAccepting(t, transfertest.LayoutTwo)
	newcomer := made.restoration.New

	outcome, err := made.world.Transfers(t, newcomer).
		AcceptDraft(t.Context(), made.world.Account.ID, draftFrame(made.draft))
	require.NoError(t, err)
	requireAccepted(t, outcome, made.draft, newcomer)

	require.Equal(t, outcome.Acceptance, made.storedAcceptanceOf(t, newcomer).Bytes)
	require.Zero(t, count(t, newcomer, "SELECT count(*) FROM accounts"), "the new holder holds an account row")

	share, found := restoredShareOf(t, newcomer, made.world.Account.ID)
	require.True(t, found)
	require.True(t, share.Attested(), "the restored share is still attached to its try")

	require.Equal(t, 1, count(t, newcomer, `SELECT count(*) FROM audit_events
		WHERE event_type = 'transfer_certificate_accepted' AND vault_id = $1 AND account_id IS NULL`,
		made.world.VaultID().UUID()))
	require.Equal(t, [3]int{0, 0, 0}, stateRows(t, newcomer), "an acceptance wrote a row of the account's state")
}

// A draft delivered again is answered from the acceptance row, byte for
// byte: nothing is signed again and no second event is recorded.
func TestARepeatedDraftIsAnsweredFromTheAcceptanceRow(t *testing.T) {
	t.Parallel()

	made := newAccepting(t, transfertest.LayoutTwo)
	made.recordBase(t, made.kept)

	signer := newCountingSigner()
	transfers := made.signing(t, made.kept, signer)

	first, err := transfers.AcceptDraft(t.Context(), made.world.Account.ID, draftFrame(made.draft))
	require.NoError(t, err)
	requireAccepted(t, first, made.draft, made.kept)

	second, err := transfers.AcceptDraft(t.Context(), made.world.Account.ID, draftFrame(made.draft))
	require.NoError(t, err)

	require.Equal(t, first, second, "the repeat is not answered byte for byte")
	require.Len(t, signer.signed(), 1, "the repeat was signed again")
	require.Equal(t, 1, acceptedEvents(t, made.kept))
}

// otherDraft is a draft of the same try and key epoch as made's with
// another certificate hash.
func (a accepting) otherDraft() *artifacts.AccountCertificate {
	other := *a.draft
	other.CreatedAtUnixMs++

	return &other
}

// A second draft of the epoch the node accepted, with another hash, is
// certificate_conflict and signs nothing. Two such drafts delivered at once
// both pass the first look and are both signed, but one acceptance row and
// one event exist, the other is refused, and its signature is answered to
// no one.
//
//nolint:tparallel // the subtests run in turn on this test's databases: a test holding a throwaway database does not wait for parallel subtests (pgtest's slots).
func TestTwoDraftsOfOneEpochGetOneAcceptance(t *testing.T) {
	t.Parallel()

	made := newAccepting(t, transfertest.LayoutTwo)
	other := made.otherDraft()
	require.NotEqual(t, made.draft.Hash(), other.Hash())

	//nolint:paralleltest // the subtests run in turn; see above.
	t.Run("one after the other", func(t *testing.T) {
		party := made.kept
		made.recordBase(t, party)

		signer := newCountingSigner()
		transfers := made.signing(t, party, signer)

		first, err := transfers.AcceptDraft(t.Context(), made.world.Account.ID, draftFrame(made.draft))
		require.NoError(t, err)
		requireAccepted(t, first, made.draft, party)

		second, err := transfers.AcceptDraft(t.Context(), made.world.Account.ID, draftFrame(other))
		require.NoError(t, err)
		requireRefused(t, second, transfer.ReasonCertificateConflict)
		require.Len(t, signer.signed(), 1, "the second draft was signed")
		require.Equal(t, made.draft.Hash(), made.storedAcceptanceOf(t, party).CertificateHash)
	})

	//nolint:paralleltest // the subtests run in turn; see above.
	t.Run("at once", func(t *testing.T) {
		party := made.restoration.Kept[1]
		made.recordBase(t, party)

		// Each signs only once both passed the first look.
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

		for i, draft := range []*artifacts.AccountCertificate{made.draft, other} {
			done.Go(func() {
				outcomes[i], errs[i] = transfers.AcceptDraft(t.Context(), made.world.Account.ID, draftFrame(draft))
			})
		}

		done.Wait()
		require.NoError(t, errors.Join(errs...))
		require.Len(t, signer.signed(), 2, "both drafts were not signed")

		stored := made.storedAcceptanceOf(t, party)
		answered := 0

		for _, outcome := range outcomes {
			if outcome.Acceptance == nil {
				requireRefused(t, outcome, transfer.ReasonCertificateConflict)

				continue
			}

			answered++

			require.Equal(t, stored.Bytes, outcome.Acceptance, "an answer is not the stored acceptance")
		}

		require.Equal(t, 1, answered, "both drafts or neither were answered with an acceptance")
		require.Equal(t, 1, acceptedEvents(t, party))

		winner, err := artifact.Decode(stored.Bytes)
		require.NoError(t, err)

		losers := 0

		for _, signature := range signer.signed() {
			if string(signature) != string(winner.IdentitySignature) {
				losers++
			}
		}

		require.Equal(t, 1, losers, "the losing signature is the stored one")
	})
}

// A draft at a key epoch at or below the node's mark is certificate_conflict
// and signs nothing, though its try is the node's own.
func TestADraftBelowTheMarkIsNotSigned(t *testing.T) {
	t.Parallel()

	made := newAccepting(t, transfertest.LayoutTwo)
	made.recordBase(t, made.kept)

	_, err := made.kept.Database.Owner.Exec(t.Context(),
		"UPDATE account_acceptances SET key_epoch = 9 WHERE account_id = $1", made.world.Account.ID.UUID())
	require.NoError(t, err)

	signer := newCountingSigner()
	outcome, err := made.signing(t, made.kept, signer).
		AcceptDraft(t.Context(), made.world.Account.ID, draftFrame(made.draft))
	require.NoError(t, err)
	requireRefused(t, outcome, transfer.ReasonCertificateConflict)
	require.Empty(t, signer.signed())
	require.Zero(t, acceptedEvents(t, made.kept))
}

// A draft whose predecessor the node does not hold yet as history is
// answered with nothing, and nothing is signed or stored; once the base is
// recorded, the same draft is accepted.
func TestADraftWithoutItsPredecessorIsAnsweredWithNothing(t *testing.T) {
	t.Parallel()

	made := newAccepting(t, transfertest.LayoutTwo)

	signer := newCountingSigner()
	transfers := made.signing(t, made.kept, signer)

	outcome, err := transfers.AcceptDraft(t.Context(), made.world.Account.ID, draftFrame(made.draft))
	require.NoError(t, err)
	requireAnswersNothing(t, outcome, transfer.ReasonPredecessorNotYet)
	require.Empty(t, signer.signed())
	require.Zero(t, made.storedAcceptanceOf(t, made.kept).KeyEpoch, "the mark moved")
	require.Zero(t, acceptedEvents(t, made.kept))

	made.recordBase(t, made.kept)

	outcome, err = transfers.AcceptDraft(t.Context(), made.world.Account.ID, draftFrame(made.draft))
	require.NoError(t, err)
	requireAccepted(t, outcome, made.draft, made.kept)
}

// A draft of a try the node replaced by a later one is not_matched: the
// node no longer holds what it would judge the draft against.
func TestADraftOfATryTheNodeReplacedIsRefused(t *testing.T) {
	t.Parallel()

	made := newAccepting(t, transfertest.LayoutTwo)
	made.recordBase(t, made.kept)

	replaced, err := made.world.Transfers(t, made.kept).AdmitManifest(t.Context(),
		made.world.Admission(made.world.Manifest(2), newAttemptID()))
	require.NoError(t, err)
	require.Nil(t, replaced.Refusal, "the later try was refused")

	signer := newCountingSigner()
	outcome, err := made.signing(t, made.kept, signer).
		AcceptDraft(t.Context(), made.world.Account.ID, draftFrame(made.draft))
	require.NoError(t, err)
	requireRefused(t, outcome, transfer.ReasonNotMatched)
	require.Empty(t, signer.signed())
}

// A draft whose target is no longer the node's current final version is
// version_moved.
func TestADraftWhoseTargetIsNoLongerCurrentIsRefused(t *testing.T) {
	t.Parallel()

	made := newAccepting(t, transfertest.LayoutTwo)
	made.recordBase(t, made.kept)
	made.world.Replace(t, made.restoration.Kept[1])

	signer := newCountingSigner()
	outcome, err := made.signing(t, made.kept, signer).
		AcceptDraft(t.Context(), made.world.Account.ID, draftFrame(made.draft))
	require.NoError(t, err)
	requireRefused(t, outcome, transfer.ReasonVersionMoved)
	require.Empty(t, signer.signed())
}

// rewriteShare changes, on party, the own public share it stores for the
// seat of the world's account in table.
func (a accepting) rewriteShare(t *testing.T, party *transfertest.Party, table, seat string) {
	t.Helper()

	tag, err := party.Database.Owner.Exec(t.Context(), "UPDATE "+table+
		" SET own_public_share = set_byte(own_public_share, 32, get_byte(own_public_share, 32) # 1)"+
		" WHERE account_id = $1 AND seat = $2", a.world.Account.ID.UUID(), seat)
	require.NoError(t, err)
	require.Positive(t, tag.RowsAffected(), "party %s stores no %s row of the seat", party.ID, table)
}

// A draft in which another seat's key attestation names an own public share
// other than one the node stores for the seat, in a backup copy or in its
// pin, is certificate_invalid and signs nothing. Over a first-layout base,
// whose certificate records no share of any seat, this comparison is the
// only guard.
func TestADraftWhoseSeatShareDiffersFromAStoredCopyIsRefused(t *testing.T) {
	t.Parallel()

	differs(t, "backup_copies")
}

func TestADraftWhoseSeatShareDiffersFromAPinIsRefused(t *testing.T) {
	t.Parallel()

	differs(t, "backup_pins")
}

func differs(t *testing.T, table string) {
	t.Helper()

	for name, layout := range map[string]transfertest.Layout{
		"a second-layout base": transfertest.LayoutTwo, "a first-layout base": transfertest.LayoutOne,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			made := newAccepting(t, layout)
			made.recordBase(t, made.kept)
			made.rewriteShare(t, made.kept, table, made.world.SeatOf(t, made.restoration.Kept[1]))

			signer := newCountingSigner()
			outcome, err := made.signing(t, made.kept, signer).
				AcceptDraft(t.Context(), made.world.Account.ID, draftFrame(made.draft))
			require.NoError(t, err)
			requireRefused(t, outcome, transfer.ReasonCertificateInvalid)
			require.Empty(t, signer.signed())
		})
	}
}

// A new holder whose restored share is not the one the draft names for its
// seat signs nothing: share_mismatch.
func TestANewHolderWithoutTheAttestedShareSignsNothing(t *testing.T) {
	t.Parallel()

	made := newAccepting(t, transfertest.LayoutTwo)
	newcomer := made.restoration.New
	made.rewriteShare(t, newcomer, "restored_shares", made.restoration.Seat)

	signer := newCountingSigner()
	outcome, err := made.signing(t, newcomer, signer).
		AcceptDraft(t.Context(), made.world.Account.ID, draftFrame(made.draft))
	require.NoError(t, err)
	requireRefused(t, outcome, transfer.ReasonShareMismatch)
	require.Empty(t, signer.signed())

	share, found := restoredShareOf(t, newcomer, made.world.Account.ID)
	require.True(t, found)
	require.False(t, share.Attested(), "a refused draft detached the share")
}

// The acceptance is signed with no unit open: no lock is held across the
// custodian.
func TestTheAcceptanceIsSignedOutsideTheUnit(t *testing.T) {
	t.Parallel()

	made := newAccepting(t, transfertest.LayoutTwo)
	made.recordBase(t, made.kept)

	var inUnit atomic.Bool

	signer := newCountingSigner()
	signer.before = func(ctx context.Context) {
		if postgres.InTransaction(ctx) {
			inUnit.Store(true)
		}
	}

	outcome, err := made.signing(t, made.kept, signer).
		AcceptDraft(t.Context(), made.world.Account.ID, draftFrame(made.draft))
	require.NoError(t, err)
	requireAccepted(t, outcome, made.draft, made.kept)
	require.Len(t, signer.signed(), 1)
	require.False(t, inUnit.Load(), "the acceptance was signed inside a unit")
}

// newAttemptID is a fresh attempt id.
func newAttemptID() ids.AttemptID {
	return ids.AttemptID(uuid.Must(uuid.NewV7()))
}

// completeOf is draft with the acceptance every holder of the world's
// current version answered it with, accepted by each now: the final
// certificate an honest hub would make of it.
func (a accepting) completeOf(t *testing.T) *artifacts.AccountCertificate {
	t.Helper()

	complete := *a.draft
	complete.Acceptances = nil

	for _, holder := range a.world.Holders() {
		if holder.ID != a.restoration.New.ID {
			a.recordBase(t, holder)
		}

		outcome, err := a.world.Transfers(t, holder).AcceptDraft(t.Context(), a.world.Account.ID, draftFrame(a.draft))
		require.NoError(t, err)
		requireAccepted(t, outcome, a.draft, holder)

		signed, err := artifact.Decode(outcome.Acceptance)
		require.NoError(t, err)

		acceptance, err := artifacts.DecodeCertificateAcceptance(signed.Canonical)
		require.NoError(t, err)

		acceptance.IdentitySignature = signed.IdentitySignature
		complete.Acceptances = append(complete.Acceptances, acceptance)
	}

	return &complete
}

// A draft of the certificate whose final form the node holds in its history
// at the draft's key epoch is answered with the node's own acceptance in
// that file, whatever its acceptance row says, and nothing is signed.
func TestADraftTheHistoryHoldsIsAnsweredFromItsFile(t *testing.T) {
	t.Parallel()

	made := newAccepting(t, transfertest.LayoutTwo)
	party := made.kept
	original := made.storedAcceptanceOf(t, party)
	complete := made.completeOf(t)
	accepted := made.storedAcceptanceOf(t, party).Bytes

	require.NoError(t, postgres.NewManager(party.Owner).DoOutermost(t.Context(), func(ctx context.Context) error {
		stored, err := postgres.NewHistoryRepo(party.Owner).Put(ctx, transfer.History{
			AccountID: made.world.Account.ID, KeyEpoch: complete.KeyEpoch, VaultID: made.world.VaultID(),
			VaultHash: complete.VaultHash, CertificateHash: complete.Hash(), File: complete.EncodeFile(),
			StoredAt: time.Now().UTC(),
		})
		if err == nil && !stored {
			err = errUnexpectedOutcome
		}

		return err
	}))

	// The acceptance row alone would let the node sign again.
	made.resetRound(t, party, original)

	signer := newCountingSigner()
	outcome, err := made.signing(t, party, signer).
		AcceptDraft(t.Context(), made.world.Account.ID, draftFrame(made.draft))
	require.NoError(t, err)
	requireAccepted(t, outcome, made.draft, party)
	require.Equal(t, accepted, outcome.Acceptance, "the answer is not the node's acceptance in the history file")
	require.Empty(t, signer.signed(), "a draft the history holds was signed")
	require.Zero(t, made.storedAcceptanceOf(t, party).KeyEpoch, "the answer from the history raised the mark")
}

// A try the node replaces between the first look and the acceptance's unit
// is not_matched there: the signature made meanwhile is answered to no one,
// and nothing is stored.
func TestATryReplacedWhileTheAcceptanceIsSignedIsNotAccepted(t *testing.T) {
	t.Parallel()

	made := newAccepting(t, transfertest.LayoutTwo)
	party := made.kept
	made.recordBase(t, party)

	signer := newCountingSigner()
	signer.before = func(ctx context.Context) {
		replaced, err := made.world.Transfers(t, party).AdmitManifest(ctx,
			made.world.Admission(made.world.Manifest(2), newAttemptID()))
		require.NoError(t, err)
		require.Nil(t, replaced.Refusal, "the later try was refused")
	}

	outcome, err := made.signing(t, party, signer).
		AcceptDraft(t.Context(), made.world.Account.ID, draftFrame(made.draft))
	require.NoError(t, err)
	requireRefused(t, outcome, transfer.ReasonNotMatched)
	require.Len(t, signer.signed(), 1, "the acceptance was not signed before the unit")
	require.Zero(t, made.storedAcceptanceOf(t, party).KeyEpoch, "an acceptance of a replaced try was stored")
	require.Zero(t, acceptedEvents(t, party))
}

// A try the node replaces between the first look and the acceptance's unit
// by a try of the same manifest and key epoch under another attempt is
// not_matched there: the attempt alone tells the two tries apart, the
// signature made meanwhile is answered to no one, and nothing is stored.
func TestATryOfAnotherAttemptAtTheSameEpochIsNotAccepted(t *testing.T) {
	t.Parallel()

	made := newAccepting(t, transfertest.LayoutTwo)
	party := made.kept
	made.recordBase(t, party)

	signer := newCountingSigner()
	signer.before = func(ctx context.Context) {
		replaced, err := made.world.Transfers(t, party).AdmitManifest(ctx,
			made.world.Admission(made.restoration.Manifest, newAttemptID()))
		require.NoError(t, err)
		require.Nil(t, replaced.Refusal, "the try of another attempt was refused")
	}

	outcome, err := made.signing(t, party, signer).
		AcceptDraft(t.Context(), made.world.Account.ID, draftFrame(made.draft))
	require.NoError(t, err)

	stored := storedTry(t, party, made.world.Account.ID, made.draft.KeyEpoch)
	require.NotEqual(t, made.restoration.AttemptID, stored.AttemptID, "the try was not replaced")
	require.Equal(t, made.restoration.Manifest.Hash(), stored.ManifestHash)

	requireRefused(t, outcome, transfer.ReasonNotMatched)
	require.Len(t, signer.signed(), 1, "the acceptance was not signed before the unit")
	require.Zero(t, made.storedAcceptanceOf(t, party).KeyEpoch, "an acceptance of a replaced try was stored")
	require.Zero(t, acceptedEvents(t, party))
}

// A frame that is no draft of a successor of the account named is
// certificate_invalid before anything is read or signed: one that carries
// acceptances, one of another account, one at key epoch 0 and bytes that
// are no certificate.
func TestAFrameThatIsNoSuccessorsDraftIsRefused(t *testing.T) {
	t.Parallel()

	made := newAccepting(t, transfertest.LayoutTwo)
	party := made.kept
	made.recordBase(t, party)

	signer := newCountingSigner()
	transfers := made.signing(t, party, signer)

	complete := made.completeOf(t)
	withAcceptances := *transfertest.CertificateFrame(complete)

	for name, tc := range map[string]struct {
		accountID ids.AccountID
		frame     pairing.CertificateFrame
	}{
		"with acceptances":   {accountID: made.world.Account.ID, frame: withAcceptances},
		"of another account": {accountID: ids.AccountID(uuid.Must(uuid.NewV7())), frame: draftFrame(made.draft)},
		"at key epoch 0":     {accountID: made.world.Account.ID, frame: draftFrame(made.world.Account.Certificate)},
		"not a certificate":  {accountID: made.world.Account.ID, frame: pairing.CertificateFrame{Canonical: []byte("x")}},
	} {
		outcome, err := transfers.AcceptDraft(t.Context(), tc.accountID, tc.frame)
		require.NoError(t, err, name)
		requireRefused(t, outcome, transfer.ReasonCertificateInvalid)
	}

	require.Empty(t, signer.signed(), "a frame that is no draft was signed")
}

// A new holder at its account limit that holds no account row, only its
// acceptance of a successor and the share that acceptance attests, still
// admits a later try of that account: the acceptance counts the account,
// so the later try adds nothing to the count.
func TestANewHolderAtItsLimitAdmitsALaterTryOfAnAccountItAccepted(t *testing.T) {
	t.Parallel()

	made := newAccepting(t, transfertest.LayoutTwo)
	newcomer := made.restoration.New
	transfers := made.world.Transfers(t, newcomer)

	outcome, err := transfers.AcceptDraft(t.Context(), made.world.Account.ID, draftFrame(made.draft))
	require.NoError(t, err)
	requireAccepted(t, outcome, made.draft, newcomer)

	require.NoError(t, transfers.Abort(t.Context(), pairing.CeremonyAbort{
		AttemptID: made.restoration.AttemptID, AccountID: made.world.Account.ID,
		AccountManifestHash: made.restoration.Manifest.Hash(),
	}))
	require.Zero(t, count(t, newcomer, "SELECT count(*) FROM transfer_tries"), "the abort left the try")

	share, found := restoredShareOf(t, newcomer, made.world.Account.ID)
	require.True(t, found, "the abort dropped the attested share")
	require.True(t, share.Attested())

	made.world.Settle(t, newcomer, 1)

	later, err := transfers.AdmitManifest(t.Context(), made.world.Admission(made.world.Manifest(2), newAttemptID()))
	require.NoError(t, err)
	require.Nil(t, later.Refusal, "a later try of an account the acceptance counts was refused at the limit")
	require.Equal(t, 1, count(t, newcomer, "SELECT count(*) FROM transfer_tries WHERE key_epoch = 2"))
}

// The hub sends a kept holder the account's certificate before the
// manifest of its try, and the draft after both: the node keeps the
// certificate it holds the account at as history when it arrives, with no
// try stored yet, and accepts the draft.
func TestAKeptHolderAcceptsInTheHubsOrder(t *testing.T) {
	t.Parallel()

	world := transfertest.NewWorld(t, backuptest.AnyTwo, transfertest.LayoutTwo)
	kept := world.Parties[0]

	require.NoError(t, world.Transfers(t, kept).RecordHeld(t.Context(), world.Account.ID,
		*transfertest.CertificateFrame(world.Account.Certificate)))
	require.Zero(t, count(t, kept, "SELECT count(*) FROM transfer_tries"), "a try was stored before the manifest")

	restoration := world.RestoreSeat(t, world.Parties[len(world.Parties)-1])
	require.Contains(t, restoration.Kept, kept)

	draft := world.Draft(t, world.Test(t, restoration))

	outcome, err := world.Transfers(t, kept).AcceptDraft(t.Context(), world.Account.ID, draftFrame(draft))
	require.NoError(t, err)
	requireAccepted(t, outcome, draft, kept)
}

// After the switch, the draft of the certificate the node stands on,
// delivered again, is answered from its certificate row with the acceptance
// that row holds, and nothing is signed.
func TestADraftAfterTheSwitchIsAnsweredFromTheCertificateRow(t *testing.T) {
	t.Parallel()

	made := newSwitching(t)
	party := made.kept
	requireSwitched(t, made.take(t, party), made.ownIn(t, party))

	signer := newCountingSigner()
	outcome, err := made.signing(t, party, signer).
		AcceptDraft(t.Context(), made.world.Account.ID, draftFrame(made.draft))
	require.NoError(t, err)
	requireAccepted(t, outcome, made.draft, party)
	require.Equal(t, made.ownIn(t, party), outcome.Acceptance, "the answer is not the certificate row's acceptance")
	require.Empty(t, signer.signed(), "a draft of the switched state was signed")
}

// After the switch, a draft of another certificate at the key epoch the node
// switched to is certificate_conflict, and nothing is signed.
func TestAnotherDraftAtTheSwitchedKeyEpochIsAConflict(t *testing.T) {
	t.Parallel()

	made := newSwitching(t)
	party := made.kept
	requireSwitched(t, made.take(t, party), made.ownIn(t, party))

	signer := newCountingSigner()
	outcome, err := made.signing(t, party, signer).
		AcceptDraft(t.Context(), made.world.Account.ID, draftFrame(made.otherDraft()))
	require.NoError(t, err)
	requireRefused(t, outcome, transfer.ReasonCertificateConflict)
	require.Empty(t, signer.signed(), "a conflicting draft was signed")
}

// A node that switched to the greater of two siblings of one version files
// the lesser as history. The lesser's draft, delivered again, is answered
// with the node's own acceptance in that history file, and nothing is
// signed.
func TestADraftOfAStateKeptAsHistoryIsAnsweredFromTheHistoryRow(t *testing.T) {
	t.Parallel()

	made := newSwitching(t)
	party := made.kept
	world := made.world

	greater := made
	greater.final = world.Complete(t, world.Draft(t, world.Test(t, world.Later(made.restoration, 2))))

	requireSwitched(t, greater.take(t, party), greater.ownIn(t, party))
	requireSwitchSilent(t, made.take(t, party), transfer.SwitchOutcomeHistory)

	signer := newCountingSigner()
	outcome, err := made.signing(t, party, signer).AcceptDraft(t.Context(), world.Account.ID, draftFrame(made.draft))
	require.NoError(t, err)
	requireAccepted(t, outcome, made.draft, party)
	require.Equal(t, made.ownIn(t, party), outcome.Acceptance, "the answer is not the acceptance in the history file")
	require.Empty(t, signer.signed(), "a draft of a state kept as history was signed")
}

// A node that joined in a later version keeps a final certificate of the
// account as history, with no acceptance of its own in it. A draft of
// another certificate at that key epoch, and the draft of the certificate
// itself, which the node never accepted, are each certificate_conflict, and
// nothing is signed.
//
//nolint:tparallel // the subtests run in turn on this test's databases: a test holding a throwaway database does not wait for parallel subtests (pgtest's slots).
func TestADraftAtAHistoryKeyEpochIsAConflictUnlessItIsTheNodesOwn(t *testing.T) {
	t.Parallel()

	made := newSwitching(t)
	joiner := made.world.Replace(t, made.restoration.Kept[1])
	requireSwitchSilent(t, made.take(t, joiner), transfer.SwitchOutcomeHistory)

	//nolint:paralleltest // the subtests run in turn; see above.
	for name, draft := range map[string]*artifacts.AccountCertificate{
		"another certificate":               made.otherDraft(),
		"the history row's own certificate": made.draft,
	} {
		t.Run(name, func(t *testing.T) {
			signer := newCountingSigner()
			outcome, err := made.signing(t, joiner, signer).
				AcceptDraft(t.Context(), made.world.Account.ID, draftFrame(draft))
			require.NoError(t, err)
			requireRefused(t, outcome, transfer.ReasonCertificateConflict)
			require.Empty(t, signer.signed(), "a draft at a history key epoch was signed")
		})
	}
}
