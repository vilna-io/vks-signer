package transfertest

import (
	"crypto/rand"
	"testing"
	"time"

	secp256k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
	dcrecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain"

	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/testutil/backuptest"
)

// compressedKeyLen is the length of a compressed secp256k1 point.
const compressedKeyLen = 33

// Final is the final certificate of draft: its canonical bytes with the
// acceptances the holders answered its draft with attached, as the hub
// assembles it and a frame carries it.
func (*World) Final(
	t *testing.T, draft *artifacts.AccountCertificate, acceptances ...artifact.Signed,
) *artifacts.AccountCertificate {
	t.Helper()

	final, err := artifact.AssembleCertificate(draft.Canonical(), acceptances)
	require.NoError(t, err)

	return final
}

// FinalUnderAnotherKey is draft made final under a key of the account other
// than the one its base certifies: the same account, manifest, key epoch,
// version, lineage and certificate it continues, every holder's key
// attestation, as draft carries it, signed again over the other key and its
// address, every minimal quorum's activation test signed under that key,
// and every holder's acceptance. Each holder signs with its own custodian,
// so the certificate passes every check vks-core runs over one certificate;
// it does not continue its base, whose key differs. The other key is a
// plain secp256k1 key made for the test, and only its public half is kept.
func (w *World) FinalUnderAnotherKey(t *testing.T, draft *artifacts.AccountCertificate) *artifacts.AccountCertificate {
	t.Helper()

	key, err := secp256k1.GeneratePrivateKey()
	require.NoError(t, err)

	t.Cleanup(key.Zero)

	forged := *draft
	forged.PublicKey = key.PubKey().SerializeUncompressed()

	if len(draft.PublicKey) == compressedKeyLen {
		forged.PublicKey = key.PubKey().SerializeCompressed()
	}

	account, err := chain.NewAccount(forged.AccountManifest.AddressFormat, forged.PublicKey)
	require.NoError(t, err)

	family, err := Chains().ForFormat(forged.AccountManifest.AddressFormat)
	require.NoError(t, err)

	forged.Address, err = family.DeriveAddress(account)
	require.NoError(t, err)

	forged.KeyAttestations = nil

	for _, attestation := range draft.KeyAttestations {
		value := *attestation
		value.PublicKey, value.Address = forged.PublicKey, forged.Address

		signed, signErr := w.partyOf(t, ids.SignerID(value.SignerID)).Custodian.SignKeyAttestation(t.Context(), value)
		require.NoError(t, signErr)

		decoded, decodeErr := artifacts.DecodeKeyAttestation(signed.Canonical)
		require.NoError(t, decodeErr)

		decoded.IdentitySignature = signed.IdentitySignature
		forged.KeyAttestations = append(forged.KeyAttestations, decoded)
	}

	forged.ActivationTests = nil

	for _, test := range draft.ActivationTests {
		forged.ActivationTests = append(forged.ActivationTests, w.signedTest(t, &forged, key, test.QuorumSignerIDs))
	}

	forged.Acceptances = nil

	for _, holder := range w.Holders() {
		forged.Acceptances = append(forged.Acceptances, w.accepted(t, holder, &forged))
	}

	return &forged
}

// signedTest is an activation test of certificate for quorum, its challenge
// signed under key and attested by every member with its custodian.
func (w *World) signedTest(
	t *testing.T, certificate *artifacts.AccountCertificate, key *secp256k1.PrivateKey, quorum []uuid.UUID,
) *artifacts.ActivationTest {
	t.Helper()

	nonce := make([]byte, backuptest.ActivationNonceLen)
	_, err := rand.Read(nonce)
	require.NoError(t, err)

	challenge := &artifacts.ActivationChallenge{
		Version: artifacts.ActivationChallengeVersion, AccountID: certificate.AccountID,
		AccountManifestHash: certificate.AccountManifestHash, KeyEpoch: certificate.KeyEpoch,
		AttemptID: uuid.Must(uuid.NewV7()), PublicKey: certificate.PublicKey, Nonce: nonce,
	}
	digest := challenge.Digest()

	test := &artifacts.ActivationTest{
		QuorumSignerIDs: quorum, ChallengeHash: challenge.Hash(),
		Signature: dcrecdsa.Sign(key, digest[:]).Serialize(), Attestations: nil,
	}

	for _, member := range quorum {
		attestation := &artifacts.ActivationAttestation{
			Version: artifacts.ActivationAttestationVersion, SignerID: member, AccountID: certificate.AccountID,
			AccountManifestHash: certificate.AccountManifestHash, KeyEpoch: certificate.KeyEpoch,
			AttemptID: challenge.AttemptID, ChallengeHash: challenge.Hash(), QuorumSignerIDs: quorum,
			CreatedAtUnixMs: time.Now().UnixMilli(), IdentitySignature: nil,
		}

		signature, signErr := w.partyOf(t, ids.SignerID(member)).Custodian.SignActivationAttestation(
			t.Context(), domainsigner.ActivationAttestationCanonical(attestation.Canonical()))
		require.NoError(t, signErr)

		attestation.IdentitySignature = signature
		test.Attestations = append(test.Attestations, attestation)
	}

	return test
}

// accepted is holder's acceptance of certificate, signed with its custodian.
func (*World) accepted(
	t *testing.T, holder *Party, certificate *artifacts.AccountCertificate,
) *artifacts.CertificateAcceptance {
	t.Helper()

	acceptance := &artifacts.CertificateAcceptance{
		Version: artifacts.CertificateAcceptanceVersion, SignerID: holder.ID.UUID(),
		AccountID: certificate.AccountID, AccountManifestHash: certificate.AccountManifestHash,
		KeyEpoch: certificate.KeyEpoch, CertificateHash: certificate.Hash(), CreatedAtUnixMs: time.Now().UnixMilli(),
		IdentitySignature: nil,
	}

	signature, err := holder.Custodian.SignCertificateAcceptance(
		t.Context(), domainsigner.CertificateAcceptanceCanonical(acceptance.Canonical()))
	require.NoError(t, err)

	acceptance.IdentitySignature = signature

	return acceptance
}
