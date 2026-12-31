//nolint:testpackage // decodes account manifest frames through the unexported decodeHubFrame.
package hubclient

import (
	"bytes"
	"math"
	"strings"
	"testing"

	dcrsecp256k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/keyprofile"
	"github.com/vilna-io/vks-core/protocol"
	relayv1 "github.com/vilna-io/vks-proto/vks/relay/v1"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
)

// accountManifestFrame is an account manifest announcement carrying
// manifest and naming baseKeyEpoch as the base of a transfer, run by a set T
// of one holder.
func accountManifestFrame(manifest []byte, baseKeyEpoch uint64) *relayv1.HubFrame {
	accountID, attemptID, holder := uuid.New(), uuid.New(), uuid.New()

	frame := &relayv1.HubFrame{}
	frame.SetAccountManifest(relayv1.AccountManifest_builder{
		AccountId: accountID[:], AttemptId: attemptID[:],
		StartsAtUnixMs: new(int64(100)), ManifestCanonical: manifest,
		KeyEpoch: new(uint64(4)), AttemptDeadlineUnixMs: new(int64(900)),
		BaseKeyEpoch: new(baseKeyEpoch), QuorumSignerIds: [][]byte{holder[:]},
	}.Build())

	return frame
}

// A change of access names the set T it is run by, and the node reads it in
// the hub's order without judging it: the reaction checks the order and the
// set against its own records. An id of another length, a T for a key
// generation and a change without one are refused at decode, keeping the
// frame's class and the attempt it names.
func TestAChangeManifestCarriesItsQuorum(t *testing.T) {
	t.Parallel()

	first, second := uuid.New(), uuid.New()
	frame := accountManifestFrame([]byte("account-manifest"), 1)
	frame.GetAccountManifest().SetQuorumSignerIds([][]byte{second[:], first[:]})

	control := decodedControl(t, frame, pairing.ControlAccountManifest)
	require.Equal(t, []ids.SignerID{ids.SignerID(second), ids.SignerID(first)}, control.QuorumSignerIDs,
		"T was not read in the hub's order")

	refused := map[string]func(*relayv1.AccountManifest){
		"a fifteen-byte id": func(wire *relayv1.AccountManifest) {
			wire.SetQuorumSignerIds([][]byte{first[:15]})
		},
		"a change without T": func(wire *relayv1.AccountManifest) { wire.SetQuorumSignerIds(nil) },
		"a key generation with T": func(wire *relayv1.AccountManifest) {
			wire.SetKeyEpoch(0)
			wire.SetBaseKeyEpoch(0)
		},
	}

	for name, bend := range refused {
		bent := accountManifestFrame([]byte("account-manifest"), 1)
		bend(bent.GetAccountManifest())

		decoded, err := decodeHubFrame(bent)
		require.ErrorIs(t, err, pairing.ErrUndecodableFrame, name)
		require.NotErrorIs(t, err, pairing.ErrUnmappableFrame, name)
		require.Equal(t, pairing.ControlAccountManifest, decoded.Control.Class, name)
		require.False(t, decoded.Control.AttemptID.IsZero(), "%s: the refusal lost the attempt it names", name)
	}
}

// The base key epoch a transfer's manifest names reaches the worker beside
// the key epoch.
func TestTheAccountManifestCarriesTheBaseKeyEpoch(t *testing.T) {
	t.Parallel()

	control := decodedControl(t, accountManifestFrame([]byte("account-manifest"), 3), pairing.ControlAccountManifest)

	require.Equal(t, uint64(4), control.KeyEpoch)
	require.Equal(t, uint64(3), control.BaseKeyEpoch)
}

// A key generation starts from no base: a manifest at key epoch zero that
// names a base key epoch is malformed, while one naming none, or an absent
// field, reads as a key generation.
func TestAKeyGenerationNamingABaseIsUndecodable(t *testing.T) {
	t.Parallel()

	generation := func(baseKeyEpoch *uint64) *relayv1.HubFrame {
		accountID, attemptID := uuid.New(), uuid.New()

		frame := &relayv1.HubFrame{}
		frame.SetAccountManifest(relayv1.AccountManifest_builder{
			AccountId: accountID[:], AttemptId: attemptID[:], ManifestCanonical: []byte("account-manifest"),
			KeyEpoch: new(uint64(0)), BaseKeyEpoch: baseKeyEpoch,
		}.Build())

		return frame
	}

	frame, err := decodeHubFrame(generation(new(uint64(1))))
	require.ErrorIs(t, err, pairing.ErrUndecodableFrame)
	require.NotErrorIs(t, err, pairing.ErrUnmappableFrame)
	require.Equal(t, pairing.ControlAccountManifest, frame.Control.Class)
	require.False(t, frame.Control.AttemptID.IsZero(), "the refusal lost the attempt it names")

	for name, base := range map[string]*uint64{"a base of zero": new(uint64(0)), "no base": nil} {
		control := decodedControl(t, generation(base), pairing.ControlAccountManifest)
		require.Zero(t, control.BaseKeyEpoch, name)
		require.Zero(t, control.KeyEpoch, name)
	}
}

// The manifest an account manifest announcement carries is bounded before
// anything decodes or hashes it: one byte past the bound is refused with its
// class and its correlation and carries no manifest inland, and the largest
// manifest the core's constructors make fits.
func TestAnOversizedAccountManifestIsUndecodable(t *testing.T) {
	t.Parallel()

	frame, err := decodeHubFrame(accountManifestFrame(
		bytes.Repeat([]byte{0x5a}, transfer.MaxManifestCanonicalBytes+1), 0))
	require.ErrorIs(t, err, pairing.ErrUndecodableFrame)
	require.NotErrorIs(t, err, pairing.ErrUnmappableFrame, "an oversized manifest must not end the process")
	require.Equal(t, pairing.HubFrameControl, frame.Kind)
	require.Equal(t, pairing.ControlAccountManifest, frame.Control.Class)
	require.Empty(t, frame.Control.Canonical, "a refused manifest was carried inland")
	require.False(t, frame.Control.AttemptID.IsZero(), "a refused manifest lost the attempt its refusal names")

	_, err = decodeHubFrame(accountManifestFrame(nil, 0))
	require.ErrorIs(t, err, pairing.ErrUndecodableFrame, "an absent manifest is refused at decode")

	largest := largestAccountManifest(t).Canonical()
	require.LessOrEqual(t, len(largest), transfer.MaxManifestCanonicalBytes)

	control := decodedControl(t, accountManifestFrame(largest, 0), pairing.ControlAccountManifest)
	require.Equal(t, largest, control.Canonical)
}

// largestAccountManifest is the longest account manifest the core
// validates: the longest address format with its suite and every number at
// its widest.
func largestAccountManifest(t *testing.T) artifacts.AccountManifest {
	t.Helper()

	var format protocol.AddressFormat

	for _, candidate := range protocol.AddressFormatValues() {
		if _, derivable := protocol.SuiteOf(candidate); derivable && len(candidate) > len(format) {
			format = candidate
		}
	}

	suite, _ := protocol.SuiteOf(format)

	manifest := artifacts.AccountManifest{
		Version:         artifacts.AccountManifestVersion,
		AccountID:       uuid.New(),
		VaultHash:       "sha256:" + strings.Repeat("f", 64),
		AddressFormat:   format,
		Suite:           suite,
		KeyEpoch:        math.MaxUint64,
		CreatedAtUnixMs: math.MinInt64,
		ExpiresAtUnixMs: math.MaxInt64,
	}
	require.NoError(t, manifest.Validate())

	return manifest
}

// filled is size bytes of fill.
func filled(size int, fill byte) []byte { return bytes.Repeat([]byte{fill}, size) }

// activationRequestFrame is a request of a self-test carrying challenge.
func activationRequestFrame(challenge []byte) *relayv1.HubFrame {
	attemptID, member := uuid.New(), uuid.New()

	frame := &relayv1.HubFrame{}
	frame.SetActivationRequest(relayv1.ActivationRequest_builder{
		AttemptId: attemptID[:], ChallengeCanonical: challenge, QuorumSignerIds: [][]byte{member[:]},
		AttemptDeadlineUnixMs: new(int64(900)),
	}.Build())

	return frame
}

// The challenge an activation request carries is bounded before anything
// decodes or hashes it: one byte past the bound is refused with its class
// and carries nothing inland, and the largest challenge the core validates
// fits.
func TestAnOversizedActivationChallengeIsUndecodable(t *testing.T) {
	t.Parallel()

	frame, err := decodeHubFrame(activationRequestFrame(
		bytes.Repeat([]byte{0x5a}, account.MaxActivationChallengeCanonicalBytes+1)))
	require.ErrorIs(t, err, pairing.ErrUndecodableFrame)
	require.NotErrorIs(t, err, pairing.ErrUnmappableFrame, "an oversized challenge must not end the process")
	require.Equal(t, pairing.HubFrameControl, frame.Kind)
	require.Equal(t, pairing.ControlActivationRequest, frame.Control.Class)
	require.Empty(t, frame.Control.Canonical, "a refused challenge was carried inland")
	require.True(t, frame.Control.AttemptID.IsZero(), "a refused frame carried more than its class")
	require.Empty(t, frame.Control.QuorumSignerIDs, "a refused frame carried more than its class")

	largest := largestActivationChallenge(t).Canonical()
	require.LessOrEqual(t, len(largest), account.MaxActivationChallengeCanonicalBytes)

	control := decodedControl(t, activationRequestFrame(largest), pairing.ControlActivationRequest)
	require.Equal(t, largest, control.Canonical)
}

// largestActivationChallenge is the longest activation challenge the core
// validates: an uncompressed account key, the widest key epoch and a
// manifest hash of its full form.
func largestActivationChallenge(t *testing.T) *artifacts.ActivationChallenge {
	t.Helper()

	key, err := dcrsecp256k1.GeneratePrivateKey()
	require.NoError(t, err)

	challenge := &artifacts.ActivationChallenge{
		Version: artifacts.ActivationChallengeVersion, AccountID: uuid.New(),
		AccountManifestHash: "sha256:" + strings.Repeat("f", 64), KeyEpoch: math.MaxUint64,
		AttemptID: uuid.New(), PublicKey: key.PubKey().SerializeUncompressed(),
		Nonce: bytes.Repeat([]byte{0x2b}, 32),
	}

	profile, known := keyprofile.For(protocol.SuiteCBMPCEcdsaMPACv1)
	require.True(t, known)
	require.NoError(t, challenge.Validate(profile))

	return challenge
}

// signature is a 64-byte identity signature made of tag.
func signature(tag byte) []byte { return bytes.Repeat([]byte{tag}, 64) }

// wireProof is a proof of a spent key epoch as the hub lists one: a signed
// certificate acceptance whose canonical bytes are canonical.
func wireProof(canonical []byte, tag byte) *relayv1.CertificateAcceptance {
	return relayv1.CertificateAcceptance_builder{Canonical: canonical, IdentitySignature: signature(tag)}.Build()
}

// wireProofs is count proofs, each with canonical bytes of its own.
func wireProofs(count int) []*relayv1.CertificateAcceptance {
	proofs := make([]*relayv1.CertificateAcceptance, 0, count)
	for i := range count {
		proofs = append(proofs, wireProof([]byte{'p', byte('a' + i)}, byte(i+1)))
	}

	return proofs
}

// The proofs of a spent key epoch a transfer's manifest lists reach the
// worker as the hub sent them, the largest proof the bound admits included;
// a manifest listing none carries none.
func TestAManifestCarriesItsProofs(t *testing.T) {
	t.Parallel()

	largest := filled(account.MaxAcceptanceBytes, 0x61)
	frame := accountManifestFrame([]byte("account-manifest"), 1)
	frame.GetAccountManifest().SetKeyEpoch(3)
	frame.GetAccountManifest().SetSpentEpochProofs([]*relayv1.CertificateAcceptance{
		wireProof([]byte("first proof"), 1), wireProof(largest, 2),
	})

	control := decodedControl(t, frame, pairing.ControlAccountManifest)
	require.Equal(t, uint64(3), control.KeyEpoch)
	require.Equal(t, []pairing.SignedArtifact{
		{Canonical: []byte("first proof"), IdentitySignature: signature(1)},
		{Canonical: largest, IdentitySignature: signature(2)},
	}, control.SpentEpochProofs)

	bare := decodedControl(t, accountManifestFrame([]byte("account-manifest"), 1), pairing.ControlAccountManifest)
	require.Empty(t, bare.SpentEpochProofs, "a manifest without proofs carried some")
}

// A manifest listing more proofs than a version has holders, or one proof
// with no body, past the bound of a signed acceptance or with a signature of
// another length, is refused at decode as a malformed
// field of its class, and so is a key generation listing any: the refusal
// keeps the account and attempt it names, and no proof travels inland.
func TestTooManyOrTooLargeProofsRefuseTheManifest(t *testing.T) {
	t.Parallel()

	generation := accountManifestFrame([]byte("account-manifest"), 0)
	generation.GetAccountManifest().SetKeyEpoch(0)

	for name, tc := range map[string]struct {
		frame  *relayv1.HubFrame
		proofs []*relayv1.CertificateAcceptance
	}{
		"six proofs": {accountManifestFrame([]byte("account-manifest"), 1), wireProofs(transfer.MaxSpentEpochProofs + 1)},
		"a proof past its bound": {
			accountManifestFrame([]byte("account-manifest"), 1),
			[]*relayv1.CertificateAcceptance{wireProof(overLong(account.MaxAcceptanceBytes, 0x61), 1)},
		},
		"a proof on a key generation": {generation, wireProofs(1)},
		"a proof with no body": {
			accountManifestFrame([]byte("account-manifest"), 1),
			[]*relayv1.CertificateAcceptance{wireProof(nil, 1)},
		},
		"a proof with a short signature": {
			accountManifestFrame([]byte("account-manifest"), 1),
			[]*relayv1.CertificateAcceptance{relayv1.CertificateAcceptance_builder{
				Canonical: []byte("a proof"), IdentitySignature: bytes.Repeat([]byte{1}, 63),
			}.Build()},
		},
		"a proof with a long signature": {
			accountManifestFrame([]byte("account-manifest"), 1),
			[]*relayv1.CertificateAcceptance{relayv1.CertificateAcceptance_builder{
				Canonical: []byte("a proof"), IdentitySignature: bytes.Repeat([]byte{1}, 65),
			}.Build()},
		},
	} {
		frame := tc.frame
		frame.GetAccountManifest().SetSpentEpochProofs(tc.proofs)

		decoded, err := decodeHubFrame(frame)
		require.ErrorIs(t, err, pairing.ErrUndecodableFrame, name)
		require.NotErrorIs(t, err, pairing.ErrUnmappableFrame, name)
		require.Equal(t, pairing.ControlAccountManifest, decoded.Control.Class, name)
		require.False(t, decoded.Control.AccountID.IsZero(), "%s: the refusal lost the account it names", name)
		require.False(t, decoded.Control.AttemptID.IsZero(), "%s: the refusal lost the attempt it names", name)
		require.Empty(t, decoded.Control.SpentEpochProofs, "%s: a refused proof was carried inland", name)
	}
}

// Only the session's settling of a reaction may send a frame's follower,
// and it splits the follower off before either frame is encoded: a frame
// that still carries one is the node's defect, refused here rather than
// sent without its follower.
func TestAFrameWithAFollowerIsNotEncoded(t *testing.T) {
	t.Parallel()

	refusal := &pairing.SignerFrame{
		Kind:  pairing.SignerFrameError,
		Error: &pairing.ProtocolError{Code: pairing.ErrorInvalidEnvelope, Message: "refused"},
	}

	_, err := encodeSignerFrame(*refusal, testBackends())
	require.NoError(t, err, "the follower alone is an ordinary frame")

	_, err = encodeSignerFrame(pairing.SignerFrame{
		Kind: pairing.SignerFrameResponse,
		Response: &pairing.ControlResponse{
			Class:    pairing.ResponseCertificateAcceptance,
			Artifact: pairing.SignedArtifact{Canonical: []byte("acceptance"), IdentitySignature: signature(1)},
		},
		Follow: refusal,
	}, testBackends())
	require.ErrorIs(t, err, pairing.ErrUnmappableFrame)
}
