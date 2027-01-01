package transferservice_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/identity"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
)

// finalScene is the draft scene with the draft made final: every holder of
// the current version accepted it, a, b and n. The base at key epoch 0
// under the base version is final as the draft scene made it.
type finalScene struct {
	draftScene

	final *artifacts.AccountCertificate
}

func newFinalScene(t *testing.T) finalScene {
	t.Helper()

	scene := finalScene{draftScene: newDraftScene(t)}

	final := *scene.draft
	final.Acceptances = scene.acceptances(t, &final, scene.a, scene.b, scene.n)
	verified := artifacts.VerifySuccessor(scene.certificate, &final, testChains)
	failure, _ := verified.FirstFailure()
	require.True(t, verified.OK(), "the final does not continue the base: %s %s", failure.Name, failure.Detail)

	scene.final = &final

	return scene
}

// as makes the scene's node the node of member: its identity and key, with
// no row of the account, no certificate and no share.
func (s finalScene) as(member holder) finalScene {
	s.node.self, s.node.signerKey = identityOf(member), member.private
	s.node.held = nil
	s.node.certificates = map[int64]*account.CertificateRow{}
	s.node.shares = map[int64]*account.Material{}

	return s
}

// activeAt makes the node hold the account active at keyEpoch.
func (s finalScene) activeAt(t *testing.T, keyEpoch int64) finalScene {
	t.Helper()

	s.node.held = s.activeAccount(t)
	s.node.held.KeyEpoch = keyEpoch

	return s
}

// take hands certificate to the scene's node.
func (s finalScene) take(t *testing.T, certificate *artifacts.AccountCertificate) transfer.Final {
	t.Helper()

	taken, err := s.node.service().TakeFinal(t.Context(), s.accountID, certificate)
	require.NoError(t, err)

	return taken
}

// refusedFor asserts that certificate is refused for reason with nothing
// signed and nothing written.
func (s finalScene) refusedFor(t *testing.T, certificate *artifacts.AccountCertificate, reason transfer.FinalReason) {
	t.Helper()

	taken := s.take(t, certificate)
	require.Equal(t, reason, taken.Refused)
	require.Nil(t, taken.Stored)
	require.Zero(t, s.node.statements, "a refused final was stated")
	require.Empty(t, s.node.writes(), "a refused final wrote")
}

// requireStated asserts that taken is the statement the node's row at the
// certificate's key epoch stores, beside the certificate's file, and that it
// verifies under key, naming signer, the account, the key epoch and the
// certificate.
func requireStated(
	t *testing.T, node *store, taken transfer.Final, certificate *artifacts.AccountCertificate,
	signer ids.SignerID, key identity.PublicKey,
) {
	t.Helper()

	require.Empty(t, taken.Refused)
	require.NotNil(t, taken.Stored)

	row := node.certificates[int64(certificate.KeyEpoch)]
	require.NotNil(t, row)
	require.Equal(t, certificate.Hash(), row.CertificateHash)
	require.True(t, bytes.Equal(certificate.EncodeFile(), row.File), "the row does not hold the final's file")
	require.Equal(t, row.Stored, taken.Stored, "the answer is not the stored statement")

	stored, err := artifacts.DecodeCertificateStored(taken.Stored.Canonical)
	require.NoError(t, err)

	stored.IdentitySignature = taken.Stored.Signature
	require.NoError(t, stored.Verify(key))
	require.Equal(t, signer.UUID(), stored.SignerID)
	require.Equal(t, certificate.AccountID, stored.AccountID)
	require.Equal(t, certificate.KeyEpoch, stored.KeyEpoch)
	require.Equal(t, certificate.Hash(), stored.CertificateHash)
}

// A holder new to the account stores the base it receives under the vault
// row and the settings row, in the node's order: it holds no row of the
// account, and a key generation's admission checks under the settings row
// that the node stores no certificate of the account. It writes the final's
// file and its statement, and nothing else; the same final delivered again
// is answered with the stored statement, byte for byte, with nothing signed
// or written again.
func TestTheStoredStatementRepeatsByteForByte(t *testing.T) {
	t.Parallel()

	scene := newFinalScene(t)
	newcomer := scene.as(scene.n)

	taken := newcomer.take(t, scene.certificate)
	requireStated(t, newcomer.node, taken, scene.certificate, scene.n.id, scene.n.public)
	require.Equal(t, []string{"lock vault", "lock account", "lock settings", "lock account"}, newcomer.node.locks())
	require.Equal(t, []string{"PutFinal"}, newcomer.node.writes())
	require.Nil(t, newcomer.node.held, "a base created a row of the account")
	require.Empty(t, newcomer.node.shares)

	repeated := newcomer.take(t, scene.certificate)
	require.Equal(t, taken, repeated)
	require.True(t, bytes.Equal(taken.Stored.Canonical, repeated.Stored.Canonical))
	require.True(t, bytes.Equal(taken.Stored.Signature, repeated.Stored.Signature))
	require.Equal(t, 1, newcomer.node.statements, "a repeat was stated again")
	require.Equal(t, []string{"PutFinal"}, newcomer.node.writes())
}

// A final at or below the account's active key epoch is verified, stored
// and answered stored, and changes nothing else: below it, the key
// generation's final at key epoch 0 of an account active at 1; at it, the
// final at key epoch 1, verified against the stored final it continues.
func TestAFinalAtOrBelowTheActiveEpochIsStoredNotApplied(t *testing.T) {
	t.Parallel()

	below := newFinalScene(t).activeAt(t, 1)
	delete(below.node.certificates, 0)
	held := below.node.held.Clone()

	requireStated(t, below.node, below.take(t, below.certificate), below.certificate, below.a.id, below.a.public)
	require.Equal(t, []string{"PutFinal"}, below.node.writes())
	require.Equal(t, held, below.node.held, "the account moved")
	require.Equal(t, account.MaterialStatePending, below.node.shares[1].State)
	require.Equal(t, account.MaterialStateActive, below.node.shares[0].State)
	require.Equal(t, []string{"lock vault", "lock account"}, below.node.locks())

	at := newFinalScene(t).activeAt(t, 1)

	requireStated(t, at.node, at.take(t, at.final), at.final, at.a.id, at.a.public)
	require.Equal(t, []string{"PutFinal"}, at.node.writes())
	require.Equal(t, account.MaterialStatePending, at.node.shares[1].State, "a stored final moved the share")

	other := newFinalScene(t).activeAt(t, 1)
	forged := *other.final
	forged.Acceptances = forged.Acceptances[1:]
	other.refusedFor(t, &forged, transfer.FinalReasonFinalInvalid)
}

// A row of another certificate at the final's key epoch, final or only
// accepted, refuses the final as a check it fails.
func TestAFinalWithAnotherHashAtAStoredEpochIsCheckFailed(t *testing.T) {
	t.Parallel()

	for _, final := range []bool{true, false} {
		scene := newFinalScene(t).activeAt(t, 0)

		other := *scene.certificate
		other.DKGAttemptID = uuid.New()
		row := finalRow(&other, scene.now)

		if !final {
			row.File, row.Stored = nil, nil
			row.Acceptance = &account.SignedBytes{Bytes: []byte("an acceptance"), Hash: other.Hash()}
		}

		scene.node.certificates[0] = row

		scene.refusedFor(t, scene.certificate, transfer.FinalReasonStoredOther)
	}
}

// A final of a vault the node holds no row of is refused not_participant;
// one of a vault the node only joins is not final for it yet. Neither is
// stored.
func TestAFinalOfAnUnknownVaultIsNotParticipant(t *testing.T) {
	t.Parallel()

	unknown := newFinalScene(t).as(newFinalScene(t).n)
	unknown.node.memory = vault.Memory{}
	unknown.refusedFor(t, unknown.certificate, transfer.FinalReasonUnknownVault)

	scene := newFinalScene(t)
	joining := scene.as(scene.n)
	joining.node.memory.Vault = new(vault.Vault)
	*joining.node.memory.Vault = *scene.memory.Vault
	joining.node.memory.Vault.State = vault.StateJoining
	joining.refusedFor(t, scene.certificate, transfer.FinalReasonVersionNotYet)
}

// The node's own records place the account: a final is refused when the
// node holds the account in another vault than the final's version, holds a
// final of it in another vault, or holds it in its key generation or ended.
func TestAFinalOfAnAccountPlacedElsewhereIsCheckFailed(t *testing.T) {
	t.Parallel()

	elsewhere := newFinalScene(t).activeAt(t, 0)
	elsewhere.node.held.VaultID = ids.VaultID(uuid.New())
	elsewhere.refusedFor(t, elsewhere.final, transfer.FinalReasonAccountElsewhere)

	scene := newFinalScene(t)
	newcomer := scene.as(scene.n)
	foreign := finalRow(scene.certificate, scene.now)
	foreign.VaultID = ids.VaultID(uuid.New())
	newcomer.node.certificates[0] = foreign
	newcomer.refusedFor(t, scene.final, transfer.FinalReasonAccountElsewhere)

	generating := newFinalScene(t).activeAt(t, 0)
	generating.node.held.State = account.StateProvisioning
	generating.refusedFor(t, generating.certificate, transfer.FinalReasonAccountElsewhere)

	ended := newFinalScene(t).activeAt(t, 0)
	ended.node.held.State = account.StateFailed
	ended.refusedFor(t, ended.certificate, transfer.FinalReasonAccountElsewhere)
}

// A node the final's version removed, and whose current version gives it no
// seat, is not moved: the final is refused not_participant and nothing is
// written.
func TestARemovedNodeIsNotMoved(t *testing.T) {
	t.Parallel()

	scene := newFinalScene(t).activeAt(t, 0)
	scene.node.self, scene.node.signerKey = identityOf(scene.c), scene.c.private

	scene.refusedFor(t, scene.final, transfer.FinalReasonNoSeat)
	require.Equal(t, account.MaterialStateActive, scene.node.shares[0].State)
}

// A final above the active state that the node holds its share and its
// acceptance of is the one a switch takes; the node does not take it, and
// refuses it with nothing written. Without its predecessor the final waits,
// and without the node's share it is no_share.
func TestAFinalAboveTheActiveStateIsNotTaken(t *testing.T) {
	t.Parallel()

	held := newFinalScene(t).activeAt(t, 0)
	held.refusedFor(t, held.final, transfer.FinalReasonSwitch)

	behind := newFinalScene(t).activeAt(t, 0)
	delete(behind.node.certificates, 0)
	behind.refusedFor(t, behind.final, transfer.FinalReasonPredecessorNotYet)

	snapshot := newFinalScene(t).activeAt(t, 0)
	delete(snapshot.node.shares, 1)
	snapshot.refusedFor(t, snapshot.final, transfer.FinalReasonNoShare)
}

// A statement the unit does not store never leaves the node. A unit that
// fails to commit answers nothing and leaves no row, and the next delivery
// states the final again; a unit that finds the final stored meanwhile
// answers the statement stored with it, not the one just signed.
func TestAFailingUnitYieldsNoStoredAnswer(t *testing.T) {
	t.Parallel()

	scene := newFinalScene(t)
	lost := scene.as(scene.n)
	lost.node.failUnit = errors.New("the commit failed")

	taken, err := lost.node.service().TakeFinal(t.Context(), lost.accountID, scene.certificate)
	require.Error(t, err)
	require.Equal(t, transfer.Final{}, taken)
	require.Equal(t, 1, lost.node.statements)
	require.Empty(t, lost.node.certificates, "the failed unit left its row")

	lost.node.failUnit = nil
	requireStated(t, lost.node, lost.take(t, scene.certificate), scene.certificate, scene.n.id, scene.n.public)
	require.Equal(t, 2, lost.node.statements)

	meanwhile := newFinalScene(t)
	raced := meanwhile.as(meanwhile.n)
	earlier := &account.SignedArtifact{
		Canonical: bytes.Repeat([]byte{1}, 134), Signature: bytes.Repeat([]byte{2}, 64),
	}
	raced.node.onUnit = func() {
		row := finalRow(meanwhile.certificate, meanwhile.now)
		row.Stored = earlier
		raced.node.certificates[0] = row
	}

	taken = raced.take(t, meanwhile.certificate)
	require.Empty(t, taken.Refused)
	require.Equal(t, earlier, taken.Stored, "the answer is not the statement stored meanwhile")
	require.Equal(t, 1, raced.node.statements)
	require.Empty(t, raced.node.writes())
}
