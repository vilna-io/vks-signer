package transferservice_test

import (
	"bytes"
	"crypto/rand"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/app/transferservice"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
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

	return newAttestedSeatIn(t, transfertest.LayoutTwo)
}

// newAttestedSeatIn is newAttestedSeat over a base of layout.
func newAttestedSeatIn(t *testing.T, layout transfertest.Layout) attestedSeat {
	t.Helper()

	made := newAccepting(t, layout)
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

// selfTestOf is the newcomer's answer to a fresh request of the self-test
// of r on the first minimal quorum of the target that contains it, with an
// honest challenge.
func (s attestedSeat) selfTestOf(t *testing.T, r transfertest.Restoration) transferservice.SelfTestAdmitted {
	t.Helper()

	world := s.made.world

	minimal, err := world.Current.AccessRule.MinimalQuorums()
	require.NoError(t, err)

	index := slices.IndexFunc(minimal, func(quorum accessrule.Quorum) bool {
		return slices.Contains(quorum, s.newcomer.ID.UUID())
	})
	require.GreaterOrEqual(t, index, 0, "no quorum of the target contains the newcomer")

	quorum := make([]ids.SignerID, len(minimal[index]))
	for i, member := range minimal[index] {
		quorum[i] = ids.SignerID(member)
	}

	nonce := make([]byte, activationNonceBytes)
	_, err = rand.Read(nonce)
	require.NoError(t, err)

	attemptID := newAttemptID()
	challenge := &artifacts.ActivationChallenge{
		Version: artifacts.ActivationChallengeVersion, AccountID: world.Account.ID.UUID(),
		AccountManifestHash: r.Manifest.Hash(), KeyEpoch: r.Manifest.KeyEpoch, AttemptID: attemptID.UUID(),
		PublicKey: world.Account.Certificate.PublicKey, Nonce: nonce,
	}

	return admitTest(t, selfTestsOf(t, s.newcomer, selfTestSeams{}), transferservice.SelfTestRequest{
		AttemptID: attemptID, Challenge: challenge.Canonical(), Quorum: quorum,
		DeadlineUnixMs: time.Now().Add(selfTestDeadline).UnixMilli(),
	})
}

// The manifest of a later try of the attested seat is answered with a key
// attestation of origin restored, signed from the attested share: its own
// public share, the base's key, address and hash, and the later try's key
// epoch and attempt. A repeat is answered from the try row byte for byte.
// The fact is the one the restore recorded -- the same account, target,
// seat, origin, own public share and base at another key epoch -- so the
// chain gains no event.
func TestALaterTryOfAnAttestedSeatIsAnsweredWithARestoredKeyAttestation(t *testing.T) {
	t.Parallel()

	held := newAttestedSeat(t)
	base := held.made.world.Account.Certificate
	events := keyAttestedEvents(t, held.newcomer)
	require.Positive(t, events, "the restore recorded no key attestation")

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
	require.Equal(t, events, keyAttestedEvents(t, held.newcomer), "the restore's fact was recorded again")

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

	// The base records another share for the seat than the planted one, so
	// the manifest is refused as well; the try stays stored for its bundle.
	admitted, err := world.Transfers(t, held.newcomer).
		AdmitManifest(t.Context(), world.Admission(held.later.Manifest, held.later.AttemptID))
	require.NoError(t, err)
	requireRefused(t, admitted, transfer.ReasonShareAttested)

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

	// The try's self-test cannot reach the share either: it answers as a
	// try that holds no share yet does.
	requireTestSilent(t, held.selfTestOf(t, held.later), transfer.ReasonShareNotYet)
}

// A bundle the checks refuse fails its own try even when the node holds a
// share an acceptance attests on the seat: the signed refusal is stored for
// the try and its self-test is no_restored_share. The attested share stays
// byte for byte, and a later try of the seat is answered with the restored
// key attestation from it again.
func TestARefusedBundleFailsItsTryAndLeavesTheAttestedShare(t *testing.T) {
	t.Parallel()

	held := newAttestedSeat(t)
	world := held.made.world
	transfers := world.Transfers(t, held.newcomer)

	first := keyAttestationOf(t, world, held.newcomer, held.admitLater(t))
	require.Equal(t, artifacts.KeyOriginRestored, first.Origin)

	// A copy whose signature is not its holder's: the copy's check refuses
	// it in a signed attestation.
	bundle := world.Bundle(t, held.later)
	bundle.Backup.IdentitySignature = bytes.Clone(bundle.Backup.IdentitySignature)
	bundle.Backup.IdentitySignature[0] ^= 1

	outcome, err := transfers.Restore(t.Context(), bundle)
	require.NoError(t, err)
	require.NotNil(t, outcome.Attestation, "the refusal was not signed")

	attestation, err := artifacts.DecodeShareRestoreAttestation(outcome.Attestation.Canonical)
	require.NoError(t, err)
	require.Equal(t, artifacts.RestoreAttestationBackupInvalid, attestation.Refusal)

	try := storedTry(t, held.newcomer, world.Account.ID, 2)
	require.Equal(t, outcome.Attestation, try.Attestation, "the refusal was not stored for the try")
	requireTestRefused(t, held.selfTestOf(t, held.later), transfer.ReasonNoRestoredShare)
	held.requireShareKept(t, held.attested)

	next := held.later
	next.AttemptID = newAttemptID()
	held.later = next

	key := keyAttestationOf(t, world, held.newcomer, held.admitLater(t))
	require.Equal(t, artifacts.KeyOriginRestored, key.Origin)
	require.Equal(t, held.attested.OwnPublicShare, key.OwnPublicShare)
	require.Equal(t, next.AttemptID.UUID(), key.AttemptID)
	held.requireShareKept(t, held.attested)
}

// A later try of the attested seat is attested only when its base records
// the attested share for the seat. Here the owner changed the attested
// share's own public share to another seat's, so a second-layout base
// records another one: the manifest is share_attested, nothing is opened or
// signed, the try holds no key attestation and no event is appended. A
// first-layout base records no share of any seat and is not compared: the
// manifest is answered with a key attestation of the share as it stands.
func TestAnAttestedShareTheBaseDoesNotRecordIsNotAttestedAgain(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		layout   transfertest.Layout
		refused  bool
		expected custodyCalls
	}{
		"a second-layout base": {layout: transfertest.LayoutTwo, refused: true, expected: custodyCalls{}},
		"a first-layout base":  {layout: transfertest.LayoutOne, expected: custodyCalls{signed: 1}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			held := newAttestedSeatIn(t, tc.layout)
			world := held.made.world

			other := recordedShareOf(t, held.made.draft, world.SeatOf(t, held.made.kept))
			require.NotEqual(t, held.attested.OwnPublicShare, other)

			tag, err := held.newcomer.Database.Owner.Exec(
				t.Context(),
				"UPDATE restored_shares SET own_public_share = $1 WHERE account_id = $2",
				other,
				world.Account.ID.UUID(),
			)
			require.NoError(t, err)
			require.EqualValues(t, 1, tag.RowsAffected())

			events := keyAttestedEvents(t, held.newcomer)
			transfers, custody := keyWatched(t, world, held.newcomer)

			outcome, err := transfers.AdmitManifest(
				t.Context(),
				world.Admission(held.later.Manifest, held.later.AttemptID),
			)
			require.NoError(t, err)
			require.Equal(t, tc.expected, custody.counts())

			try := storedTry(t, held.newcomer, world.Account.ID, 2)

			if !tc.refused {
				require.NotNil(t, keyAttestationOf(t, world, held.newcomer, outcome))
				require.Equal(t, outcome.KeyAttestation, try.KeyAttestation)

				return
			}

			requireRefused(t, outcome, transfer.ReasonShareAttested)
			require.Nil(t, outcome.KeyAttestation)
			require.Nil(t, try.KeyAttestation, "a key attestation was stored for a share the base does not record")
			require.Equal(t, events, keyAttestedEvents(t, held.newcomer))
		})
	}
}
