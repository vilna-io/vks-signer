package transferservice_test

import (
	"bytes"
	"testing"
	"time"

	secp256k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
	dcrecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
	"github.com/vilna-io/vks-signer/internal/testutil/worldtest"
)

// certifiedAt is a final certificate of accountID at keyEpoch under version,
// continuing the certificate with hash previous, made and accepted by
// holders through their own custodians: every holder's key attestation, an
// activation test of every minimal quorum, signed with a key made for the
// case, and every holder's acceptance. It passes every check of the core.
func certifiedAt(
	t *testing.T, version artifacts.VaultManifest, accountID ids.AccountID, keyEpoch uint64, previous string,
	holders ...worldtest.Party,
) *artifacts.AccountCertificate {
	t.Helper()

	now := time.Now().UTC().Truncate(time.Millisecond)

	lineage, held := holders[0].Lineage(version.Hash())
	require.True(t, held, "the holders do not hold the version")

	key, err := secp256k1.GeneratePrivateKey()
	require.NoError(t, err)

	publicKey := key.PubKey().SerializeUncompressed()

	manifest := artifacts.AccountManifest{
		Version: artifacts.AccountManifestVersion, AccountID: accountID.UUID(), VaultHash: version.Hash(),
		AddressFormat: protocol.AddressFormatEVM, Suite: protocol.SuiteCBMPCEcdsaMPACv1, KeyEpoch: keyEpoch,
		CreatedAtUnixMs: now.Add(-time.Hour).UnixMilli(), ExpiresAtUnixMs: now.Add(time.Hour).UnixMilli(),
	}

	family, err := testChains.ForFormat(manifest.AddressFormat)
	require.NoError(t, err)

	chainAccount, err := chain.NewAccount(manifest.AddressFormat, publicKey)
	require.NoError(t, err)

	address, err := family.DeriveAddress(chainAccount)
	require.NoError(t, err)

	certificate := &artifacts.AccountCertificate{
		Version: artifacts.AccountCertificateVersion, AccountID: accountID.UUID(), VaultManifest: version,
		VaultHash: version.Hash(), AccountManifest: manifest, AccountManifestHash: manifest.Hash(),
		KeyEpoch: keyEpoch, DKGAttemptID: uuid.New(), PublicKey: publicKey, Address: address,
		CreatedAtUnixMs: now.UnixMilli(), PreviousCertificateHash: previous, Lineage: lineage,
	}

	session := randomBytes(t)

	for _, holder := range holders {
		seat, seated := version.SeatOf(holder.ID.UUID())
		require.True(t, seated)

		signed, err := holder.Custodian.SignKeyAttestation(t.Context(), artifacts.KeyAttestation{
			AccountID: accountID.UUID(), AccountManifestHash: manifest.Hash(), KeyEpoch: keyEpoch,
			AttemptID: certificate.DKGAttemptID, PublicKey: publicKey, Address: address, Seat: seat,
			OwnPublicShare: ownPublicShare(t), LibrarySessionID: session, BaseCertificateHash: previous,
			CreatedAtUnixMs: now.UnixMilli(),
		})
		require.NoError(t, err)

		attestation, err := artifacts.DecodeKeyAttestation(signed.Canonical)
		require.NoError(t, err)

		attestation.IdentitySignature = signed.IdentitySignature
		certificate.KeyAttestations = append(certificate.KeyAttestations, attestation)
	}

	quorums, err := version.AccessRule.MinimalQuorums()
	require.NoError(t, err)

	for _, quorum := range quorums {
		challenge := &artifacts.ActivationChallenge{
			Version: artifacts.ActivationChallengeVersion, AccountID: accountID.UUID(),
			AccountManifestHash: manifest.Hash(), KeyEpoch: keyEpoch, AttemptID: uuid.New(), PublicKey: publicKey,
			Nonce: randomBytes(t),
		}
		digest := challenge.Digest()

		test := &artifacts.ActivationTest{
			QuorumSignerIDs: quorum, ChallengeHash: challenge.Hash(),
			Signature: dcrecdsa.Sign(key, digest[:]).Serialize(),
		}

		for _, member := range quorum {
			attestation := &artifacts.ActivationAttestation{
				Version: artifacts.ActivationAttestationVersion, SignerID: member, AccountID: accountID.UUID(),
				AccountManifestHash: manifest.Hash(), KeyEpoch: keyEpoch, AttemptID: challenge.AttemptID,
				ChallengeHash: challenge.Hash(), QuorumSignerIDs: quorum, CreatedAtUnixMs: now.UnixMilli(),
			}

			attestation.IdentitySignature, err = partyWith(t, holders, member).Custodian.SignActivationAttestation(
				t.Context(), domainsigner.ActivationAttestationCanonical(attestation.Canonical()))
			require.NoError(t, err)

			test.Attestations = append(test.Attestations, attestation)
		}

		certificate.ActivationTests = append(certificate.ActivationTests, test)
	}

	for _, holder := range holders {
		acceptance := &artifacts.CertificateAcceptance{
			Version: artifacts.CertificateAcceptanceVersion, SignerID: holder.ID.UUID(), AccountID: accountID.UUID(),
			AccountManifestHash: manifest.Hash(), KeyEpoch: keyEpoch, CertificateHash: certificate.Hash(),
			CreatedAtUnixMs: now.UnixMilli(),
		}

		acceptance.IdentitySignature, err = holder.Custodian.SignCertificateAcceptance(
			t.Context(), domainsigner.CertificateAcceptanceCanonical(acceptance.Canonical()))
		require.NoError(t, err)

		certificate.Acceptances = append(certificate.Acceptances, acceptance)
	}

	verified := certificate.Verify(testChains)
	failure, _ := verified.FirstFailure()
	require.True(t, verified.OK(), "the certificate is not final: %s %s", failure.Name, failure.Detail)

	return certificate
}

// partyWith is the one of parties with id.
func partyWith(t *testing.T, parties []worldtest.Party, id uuid.UUID) worldtest.Party {
	t.Helper()

	for _, party := range parties {
		if party.ID.UUID() == id {
			return party
		}
	}

	require.FailNow(t, "no party has the id")

	return worldtest.Party{}
}

// A holder new to the account, n, which joined the vault at its second
// version, receives the base of a change: the account's final at key epoch
// 3 under the first version, whose predecessors it never held. Before it,
// the change from that base is not yet taken; n verifies and stores the
// base with its statement, a statement that verifies under n's identity key
// and names the final, holds no row of the account for it, answers the
// final again with the same statement, and then admits the change from the
// base as its new holder, after which the base is still answered with that
// statement.
func TestANewHolderStoresABaseAtKeyEpochThreeWithoutItsPredecessors(t *testing.T) {
	t.Parallel()

	live := newLiveWorld(t)

	db := pgtest.Clone(t)
	worldtest.StoreFinalSuccessor(t, db, live.n, live.second)
	node := newLiveNode(t, db, live.n, nil)

	accountID := ids.AccountID(uuid.New())
	base := certifiedAt(t, live.first, accountID, 3, artifact.Hash([]byte("a final n never held")),
		live.a, live.b, live.c)

	change := live.changeOf(base, live.second, 4)
	change.BaseKeyEpoch = 3

	admitted := node.admit(t, change)
	require.Equal(t, transfer.ReasonBaseNotYet, admitted.Decision.Reason)
	require.Equal(t, rows{}, node.rows(t), "a refused change stored something")

	taken, err := node.service.TakeFinal(t.Context(), accountID, base)
	require.NoError(t, err)
	require.Empty(t, taken.Refused)
	require.NotNil(t, taken.Stored)

	stored, err := artifacts.DecodeCertificateStored(taken.Stored.Canonical)
	require.NoError(t, err)

	stored.IdentitySignature = taken.Stored.Signature
	require.NoError(t, stored.Verify(live.n.Identity.IdentityPublicKey))
	require.Equal(t, live.n.ID.UUID(), stored.SignerID)
	require.Equal(t, accountID.UUID(), stored.AccountID)
	require.Equal(t, uint64(3), stored.KeyEpoch)
	require.Equal(t, base.Hash(), stored.CertificateHash)

	row, found, err := postgres.NewCertificateRepo(node.handle).Get(t.Context(), accountID, 3)
	require.NoError(t, err)
	require.True(t, found)
	require.True(t, bytes.Equal(base.EncodeFile(), row.File), "the row does not hold the base's file")
	require.Equal(t, taken.Stored, row.Stored, "the answer is not the stored statement")
	require.Nil(t, row.Acceptance)
	require.Equal(t, rows{}, node.rows(t), "storing the base wrote more than its certificate row")

	repeated, err := node.service.TakeFinal(t.Context(), accountID, base)
	require.NoError(t, err)
	require.Equal(t, taken, repeated)

	change.AttemptID = ids.AttemptID(uuid.New())
	admitted = node.admit(t, change)
	require.True(t, admitted.Decision.Admitted(), "%s", admitted.Decision.Reason)
	require.Equal(t, transfer.RoleNew, admitted.Decision.Role)

	// Once n holds a row of the account, provisioning at the run's key
	// epoch, the base delivered again is still answered with its statement.
	afterAdmission, err := node.service.TakeFinal(t.Context(), accountID, base)
	require.NoError(t, err)
	require.Equal(t, taken, afterAdmission)
}
