package transferservice_test

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/testutil/transfertest"
)

// A seat's new holder that accepted a successor holds the share that
// acceptance attests, detached from its try. A later try of the same seat
// takes that share: the manifest is answered with a key attestation signed
// from it, the self-test signs with it, and a bundle of the restore the hub
// runs again is acknowledged only when it rebuilds the same share. The
// fixture restores at key epoch 1, so the acceptance is at key epoch 1 and
// the later try at key epoch 2.

// attestedSeat is a newcomer's acceptance of the draft of its restored try,
// the abort of that try, the share the acceptance attests and a later try of
// the same seat under a fresh attempt.
type attestedSeat struct {
	made     accepting
	newcomer *transfertest.Party
	attested *transfer.RestoredShare
	later    transfertest.Restoration
}

func newAttestedSeat(t *testing.T) attestedSeat {
	t.Helper()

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

	share, found := restoredShareOf(t, newcomer, made.world.Account.ID)
	require.True(t, found, "the abort dropped the attested share")
	require.True(t, share.Attested())

	later := made.restoration
	later.Manifest = made.world.Manifest(2)
	later.AttemptID = newAttemptID()

	return attestedSeat{made: made, newcomer: newcomer, attested: share, later: later}
}

// admitLater admits the later try on the newcomer through its manifest door.
func (s attestedSeat) admitLater(t *testing.T) transfer.Outcome {
	t.Helper()

	outcome, err := s.made.world.Transfers(t, s.newcomer).
		AdmitManifest(t.Context(), s.made.world.Admission(s.later.Manifest, s.later.AttemptID))
	require.NoError(t, err)
	require.Nil(t, outcome.Refusal, "the later try's manifest was refused")

	return outcome
}

// requireShareKept checks that the newcomer's restored share is the one the
// acceptance attests, byte for byte, and the only one.
func (s attestedSeat) requireShareKept(t *testing.T, want *transfer.RestoredShare) {
	t.Helper()

	share, found := restoredShareOf(t, s.newcomer, s.made.world.Account.ID)
	require.True(t, found, "the attested share is gone")
	require.Equal(t, want, share, "the attested share changed")
	require.Equal(t, 1, count(t, s.newcomer, "SELECT count(*) FROM restored_shares"))
}

// The manifest of a later try of the attested seat is answered with a key
// attestation of origin restored, signed from the attested share: its own
// public share, the base's key, address and hash, and the later try's key
// epoch and attempt. A repeat is answered from the try row byte for byte,
// and the chain holds one event of the fact.
func TestALaterTryOfAnAttestedSeatIsAnsweredWithARestoredKeyAttestation(t *testing.T) {
	t.Parallel()

	held := newAttestedSeat(t)
	base := held.made.world.Account.Certificate
	events := keyAttestedEvents(t, held.newcomer)

	first := held.admitLater(t)
	key := keyAttestationOf(t, held.made.world, held.newcomer, first)
	require.Equal(t, artifacts.KeyOriginRestored, key.Origin)
	require.Equal(t, held.attested.OwnPublicShare, key.OwnPublicShare)
	require.Equal(t, base.Hash(), key.BaseCertificateHash)
	require.Equal(t, base.PublicKey, key.PublicKey)
	require.Equal(t, base.Address, key.Address)
	require.Equal(t, held.later.Seat, key.Seat)
	require.Equal(t, uint64(2), key.KeyEpoch)
	require.Equal(t, held.later.AttemptID.UUID(), key.AttemptID)
	require.Equal(t, held.later.Manifest.Hash(), key.AccountManifestHash)

	second := held.admitLater(t)
	require.Equal(t, first.KeyAttestation, second.KeyAttestation, "the repeat was not answered byte for byte")
	require.Equal(t, events+1, keyAttestedEvents(t, held.newcomer))

	try := storedTry(t, held.newcomer, held.made.world.Account.ID, 2)
	require.Equal(t, first.KeyAttestation, try.KeyAttestation)
	require.Nil(t, try.Attestation, "a restore attestation was stored without a bundle")
	held.requireShareKept(t, held.attested)
}

// Every minimal quorum of the target self-tests the later try, the
// newcomer's included, with the attested share: each is admitted and signs,
// and the draft that continues the account with the later try is one the
// newcomer accepts against its own records.
func TestTheSelfTestOfALaterTryUsesTheAttestedShare(t *testing.T) {
	t.Parallel()

	held := newAttestedSeat(t)
	world := held.made.world

	tested := world.Test(t, held.later)

	withNewcomer := slices.ContainsFunc(tested.ActivationTests, func(test *artifacts.ActivationTest) bool {
		return slices.Contains(test.QuorumSignerIDs, held.newcomer.ID.UUID())
	})
	require.True(t, withNewcomer, "no quorum of the target contains the newcomer")

	draft := world.Draft(t, tested)
	outcome, err := world.Transfers(t, held.newcomer).AcceptDraft(t.Context(), world.Account.ID, draftFrame(draft))
	require.NoError(t, err)
	requireAccepted(t, outcome, draft, held.newcomer)
	held.requireShareKept(t, held.attested)
}

// A bundle for the later try whose rebuilt share has the attested share's
// own public share is acknowledged: the restore attestation is stored in
// the try and answers every repeat, no share is stored, the attested share
// stays byte for byte and no event is appended.
func TestABundleWithTheSameShareIsAcknowledged(t *testing.T) {
	t.Parallel()

	held := newAttestedSeat(t)
	world := held.made.world
	transfers := world.Transfers(t, held.newcomer)

	admitted := held.admitLater(t)
	require.NotNil(t, admitted.KeyAttestation)

	shares, keys := shareEvents(t, held.newcomer), keyAttestedEvents(t, held.newcomer)
	bundle := world.Bundle(t, held.later)

	outcome, err := transfers.Restore(t.Context(), bundle)
	require.NoError(t, err)
	require.Nil(t, outcome.Refusal, "the bundle was refused")
	require.NotNil(t, outcome.Attestation, "the bundle was answered with no restore attestation")

	attestation, err := artifacts.DecodeShareRestoreAttestation(outcome.Attestation.Canonical)
	require.NoError(t, err)
	require.Empty(t, attestation.Refusal, "the restore was refused")
	require.Equal(t, held.attested.OwnPublicShare, attestation.OwnPublicShare)
	require.Equal(t, uint64(2), attestation.KeyEpoch)
	require.Equal(t, held.later.AttemptID.UUID(), attestation.AttemptID)

	try := storedTry(t, held.newcomer, world.Account.ID, 2)
	require.Equal(t, outcome.Attestation, try.Attestation)
	require.Equal(t, admitted.KeyAttestation, try.KeyAttestation, "the key attestation changed")
	held.requireShareKept(t, held.attested)
	require.Equal(t, shares, shareEvents(t, held.newcomer))
	require.Equal(t, keys, keyAttestedEvents(t, held.newcomer))

	repeat, err := transfers.Restore(t.Context(), bundle)
	require.NoError(t, err)
	require.Equal(t, outcome.Attestation, repeat.Attestation, "the repeat was not answered byte for byte")
}

// A bundle whose rebuilt share has another own public share than the one
// the acceptance attests -- here the owner planted the own public share of
// another seat in the attested share's row -- is share_attested: no restore
// attestation, no share and no event is stored, and the attested share
// stays as it is.
func TestABundleWithAnotherShareIsRefused(t *testing.T) {
	t.Parallel()

	held := newAttestedSeat(t)
	world := held.made.world
	other := recordedShareOf(t, world.Account.Certificate, world.SeatOf(t, held.made.kept))

	tag, err := held.newcomer.Database.Owner.Exec(t.Context(),
		"UPDATE restored_shares SET own_public_share = $1 WHERE account_id = $2", other, world.Account.ID.UUID())
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())

	planted, found := restoredShareOf(t, held.newcomer, world.Account.ID)
	require.True(t, found)
	require.NotEqual(t, held.attested.OwnPublicShare, planted.OwnPublicShare)

	held.admitLater(t)

	shares, keys := shareEvents(t, held.newcomer), keyAttestedEvents(t, held.newcomer)

	outcome, err := world.Transfers(t, held.newcomer).Restore(t.Context(), world.Bundle(t, held.later))
	require.NoError(t, err)
	requireRefused(t, outcome, transfer.ReasonShareAttested)

	try := storedTry(t, held.newcomer, world.Account.ID, 2)
	require.Nil(t, try.Attestation, "a refused bundle stored a restore attestation")
	held.requireShareKept(t, planted)
	require.Equal(t, shares, shareEvents(t, held.newcomer))
	require.Equal(t, keys, keyAttestedEvents(t, held.newcomer))
}

// An attested share of another seat than the later try's is not the try's
// share: the manifest is answered with nothing, the try waits for its
// bundle and holds no key attestation.
func TestAnAttestedShareOfAnotherSeatIsNotUsed(t *testing.T) {
	t.Parallel()

	held := newAttestedSeat(t)
	world := held.made.world
	other := world.SeatOf(t, held.made.kept)
	require.NotEqual(t, held.later.Seat, other)

	tag, err := held.newcomer.Database.Owner.Exec(t.Context(),
		"UPDATE restored_shares SET seat = $1 WHERE account_id = $2", other, world.Account.ID.UUID())
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())

	events := keyAttestedEvents(t, held.newcomer)

	outcome := held.admitLater(t)
	require.Nil(t, outcome.KeyAttestation, "a share of another seat answered the manifest")
	require.Empty(t, outcome.Silent)

	try := storedTry(t, held.newcomer, world.Account.ID, 2)
	require.Nil(t, try.KeyAttestation)
	require.Equal(t, events, keyAttestedEvents(t, held.newcomer))
}
