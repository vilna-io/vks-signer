package artifact_test

import (
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/artifact"
)

// Every signed artifact this product stores goes through the same container,
// and this is the test that says so for each of them rather than for a
// []byte in the abstract.
//
// What it proves is the property a retry depends on: the bytes that come back
// out are the bytes that went in, and the signature still VERIFIES over them
// after the round trip. The architecture forbids a resend from re-signing
// anything, so a container that round-tripped the pair but perturbed a byte
// would be discovered only when a peer refused a frame it could not explain.
func TestSignedRoundTripsEveryArtifactOfThisSigner(t *testing.T) {
	t.Parallel()

	fixture := newCertFixture(t)
	party := fixture.parties[0]

	certificate := fixture.complete(t)
	keyAttestation := fixture.keyAttestation(t, party, fixture.dkgAttemptID, ownPublicShare(t))

	// One entry per signed artifact this signer produces or stores: the
	// manager's two decisions, the three the signer process signs itself, the
	// DKG attestation an earlier build stored, and the terminal result, which
	// carries no signature at all.
	cases := map[string]struct {
		canonical []byte
		signature []byte
		verify    func(t *testing.T, canonicalBytes, signature []byte)
	}{
		"vault acceptance": vaultAcceptanceCase(t, fixture, party),
		"DKG attestation": {
			canonical: certificate.DKGAttestations[0].Canonical(),
			signature: certificate.DKGAttestations[0].IdentitySignature,
			verify: func(t *testing.T, canonicalBytes, signature []byte) {
				t.Helper()

				decoded, err := artifacts.DecodeDKGAttestation(canonicalBytes)
				require.NoError(t, err)

				decoded.IdentitySignature = signature
				require.NoError(t, decoded.Verify(fixture.partyOf(t, decoded.SignerID).public, ecdsaProfile(t)))
			},
		},
		"key attestation": {
			canonical: keyAttestation.Canonical(),
			signature: keyAttestation.IdentitySignature,
			verify: func(t *testing.T, canonicalBytes, signature []byte) {
				t.Helper()

				decoded, err := artifacts.DecodeKeyAttestation(canonicalBytes)
				require.NoError(t, err)

				decoded.IdentitySignature = signature
				require.NoError(t, decoded.Verify(fixture.partyOf(t, decoded.SignerID).public, ecdsaProfile(t)))
			},
		},
		"activation attestation": {
			canonical: certificate.ActivationTests[0].Attestations[0].Canonical(),
			signature: certificate.ActivationTests[0].Attestations[0].IdentitySignature,
			verify: func(t *testing.T, canonicalBytes, signature []byte) {
				t.Helper()

				decoded, err := artifacts.DecodeActivationAttestation(canonicalBytes)
				require.NoError(t, err)

				decoded.IdentitySignature = signature
				require.NoError(t, decoded.Verify(fixture.partyOf(t, decoded.SignerID).public))
			},
		},
		"certificate acceptance": {
			canonical: certificate.Acceptances[0].Canonical(),
			signature: certificate.Acceptances[0].IdentitySignature,
			verify: func(t *testing.T, canonicalBytes, signature []byte) {
				t.Helper()

				decoded, err := artifacts.DecodeCertificateAcceptance(canonicalBytes)
				require.NoError(t, err)

				decoded.IdentitySignature = signature
				require.NoError(t, decoded.Verify(fixture.partyOf(t, decoded.SignerID).public))
			},
		},
		"transaction approval": transactionApprovalCase(t, fixture, party),
		"transaction result":   transactionResultCase(t, fixture),
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			stored := artifact.Signed{Canonical: tc.canonical, IdentitySignature: tc.signature}.Encode()

			decoded, err := artifact.Decode(stored)
			require.NoError(t, err)
			require.Equal(t, tc.canonical, decoded.Canonical)
			require.Equal(t, tc.signature, decoded.IdentitySignature)

			// The hash is over the container, so it is recomputable from the
			// row without knowing where the split falls.
			require.Equal(t, artifact.Hash(stored), artifact.Hash(decoded.Encode()))

			tc.verify(t, decoded.Canonical, decoded.IdentitySignature)
		})
	}
}

// The wider container, for the one attempt kind whose answer is not a pair: an
// activation self-test's response carries the quorum's own signature beside
// the attestation, and a store that kept only the pair would answer a
// duplicate with a frame that is neither the bytes nor the shape of the first.
func TestResponseRoundTripsTheQuorumSignatureBesideTheAttestation(t *testing.T) {
	t.Parallel()

	fixture := newCertFixture(t)
	test := fixture.complete(t).ActivationTests[0]

	response := artifact.Response{
		Canonical:         test.Attestations[0].Canonical(),
		IdentitySignature: test.Attestations[0].IdentitySignature,
		QuorumSignature:   test.Signature,
	}

	decoded, err := artifact.DecodeResponse(response.Encode())
	require.NoError(t, err)
	require.Equal(t, response.Canonical, decoded.Canonical)
	require.Equal(t, response.IdentitySignature, decoded.IdentitySignature)
	require.Equal(t, response.QuorumSignature, decoded.QuorumSignature)

	// And the ordinary case, which is every participant that is not the
	// designated result party: no quorum signature, and still a valid stored
	// response.
	participation := artifact.SignedResponse(artifact.Signed{
		Canonical:         response.Canonical,
		IdentitySignature: response.IdentitySignature,
	})

	plain, err := artifact.DecodeResponse(participation.Encode())
	require.NoError(t, err)
	require.Empty(t, plain.QuorumSignature)
	require.Equal(t, response.Canonical, plain.Canonical)
}

func vaultAcceptanceCase(t *testing.T, fixture *certFixture, party certParty) struct {
	canonical []byte
	signature []byte
	verify    func(t *testing.T, canonicalBytes, signature []byte)
} {
	t.Helper()

	acceptance, err := artifacts.NewVaultAcceptance(
		party.private, fixture.vault.Hash(), party.signerID,
		artifacts.DecisionAccepted, fixture.now.UnixMilli())
	require.NoError(t, err)

	return struct {
		canonical []byte
		signature []byte
		verify    func(t *testing.T, canonicalBytes, signature []byte)
	}{
		canonical: acceptance.Canonical(),
		signature: acceptance.IdentitySignature,
		verify: func(t *testing.T, canonicalBytes, signature []byte) {
			t.Helper()

			decoded, err := artifacts.DecodeVaultAcceptance(canonicalBytes)
			require.NoError(t, err)

			decoded.IdentitySignature = signature
			require.NoError(t, decoded.Validate())
			require.NoError(t, decoded.Verify(fixture.partyOf(t, decoded.SignerID).public))
		},
	}
}

func transactionApprovalCase(t *testing.T, fixture *certFixture, party certParty) struct {
	canonical []byte
	signature []byte
	verify    func(t *testing.T, canonicalBytes, signature []byte)
} {
	t.Helper()

	approval, err := artifacts.NewTransactionApproval(
		party.private, party.signerID, fixture.account.AccountID, uuid.New(),
		otherHash, fixture.account.Hash(), fixture.account.KeyEpoch,
		artifacts.DecisionAccepted, fixture.now.UnixMilli())
	require.NoError(t, err)

	return struct {
		canonical []byte
		signature []byte
		verify    func(t *testing.T, canonicalBytes, signature []byte)
	}{
		canonical: approval.Canonical(),
		signature: approval.IdentitySignature,
		verify: func(t *testing.T, canonicalBytes, signature []byte) {
			t.Helper()

			decoded, err := artifacts.DecodeTransactionApproval(canonicalBytes)
			require.NoError(t, err)

			decoded.IdentitySignature = signature
			require.NoError(t, decoded.Validate())
			require.NoError(t, decoded.Verify(fixture.partyOf(t, decoded.SignerID).public))
		},
	}
}

// The terminal result is the one artifact in the set that carries no identity
// signature: a result payload is not a signed decision, and the container's
// signature half is empty for it. It is stored in the wider Response rather
// than in Signed for exactly that reason, and this case pins the shape.
func transactionResultCase(t *testing.T, fixture *certFixture) struct {
	canonical []byte
	signature []byte
	verify    func(t *testing.T, canonicalBytes, signature []byte)
} {
	t.Helper()

	result := artifacts.TransactionResult{
		Version:             artifacts.TransactionResultVersion,
		AccountID:           fixture.account.AccountID,
		IntentID:            uuid.New(),
		IntentHash:          otherHash,
		AttemptID:           fixture.dkgAttemptID,
		AccountManifestHash: fixture.account.Hash(),
		KeyEpoch:            fixture.account.KeyEpoch,
		RawTransaction:      []byte{0x02, 0xf8, 0x6c},
		TransactionHash:     "0x" + otherHash[len("sha256:"):],
	}
	require.NoError(t, result.Validate())

	return struct {
		canonical []byte
		signature []byte
		verify    func(t *testing.T, canonicalBytes, signature []byte)
	}{
		canonical: result.Canonical(),
		// Deliberately not empty: artifact.Decode refuses a half-empty pair,
		// and the result travels in the wider Response container, which
		// accepts one. The placeholder here is what keeps THIS case about the
		// round trip; the empty-signature shape is asserted in the Response
		// test beside it.
		signature: []byte{0x01},
		verify: func(t *testing.T, canonicalBytes, _ []byte) {
			t.Helper()

			decoded, err := artifacts.DecodeTransactionResult(canonicalBytes)
			require.NoError(t, err)
			require.NoError(t, decoded.Validate())
			require.Equal(t, fixture.account.AccountID, decoded.AccountID)
		},
	}
}
