package pairing_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/envelope"
	"github.com/vilna-io/vks-core/identity"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// party is one signer as a vault manifest pins it and as a Hub answers for it.
type party struct {
	signerID    ids.SignerID
	participant artifacts.Participant
	bundle      pairing.SignerBundle
}

func newParty(t *testing.T) party {
	t.Helper()

	identityPublic, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	encryptionPublic, _, err := envelope.GenerateEncryptionKey(rand.Reader)
	require.NoError(t, err)

	raw := uuid.New()
	signerID := ids.SignerIDFromUUID(raw)

	return party{
		signerID: signerID,
		// PartyName is no longer a manifest field: v0.3.0 DERIVES it from the
		// signer id (artifacts.PartyName), so a roster entry states the id and
		// the two fingerprints and nothing else.
		participant: artifacts.Participant{
			SignerID:                 raw,
			IdentityKeyFingerprint:   identity.PublicKey(identityPublic).Fingerprint(),
			EncryptionKeyFingerprint: encryptionPublic.Fingerprint(),
		},
		bundle: pairing.SignerBundle{
			SignerID:            signerID,
			IdentityPublicKey:   identity.PublicKey(identityPublic),
			EncryptionPublicKey: encryptionPublic,
		},
	}
}

// The happy path: every peer the vault manifest names, resolved and verified,
// and this signer's own entry never taken from the Hub at all.
func TestAVerifiedRosterCarriesEveryPeerAndNeverThisSigner(t *testing.T) {
	t.Parallel()

	self, left, right := newParty(t), newParty(t), newParty(t)
	expected := []artifacts.Participant{self.participant, left.participant, right.participant}

	roster, err := pairing.VerifyRoster(expected, self.signerID,
		[]pairing.SignerBundle{left.bundle, right.bundle})
	require.NoError(t, err)

	require.Len(t, roster, 2)
	require.NotContains(t, roster, self.signerID, "this signer's own keys came from the Hub")
	require.Equal(t, left.bundle.IdentityPublicKey, roster[left.signerID].IdentityPublicKey)
	require.Equal(t, right.bundle.EncryptionPublicKey, roster[right.signerID].EncryptionPublicKey)
}

// Every hostile answer a Hub can give, and each is the same attempt-terminal
// refusal: no roster comes back, so no envelope is ever sealed to those keys.
func TestEveryUntrustworthyResolveAnswerIsRefused(t *testing.T) {
	t.Parallel()

	self, peer, stranger := newParty(t), newParty(t), newParty(t)
	expected := []artifacts.Participant{self.participant, peer.participant}

	swappedEncryption := peer.bundle
	swappedEncryption.EncryptionPublicKey = stranger.bundle.EncryptionPublicKey

	swappedIdentity := peer.bundle
	swappedIdentity.IdentityPublicKey = stranger.bundle.IdentityPublicKey

	impersonated := stranger.bundle
	impersonated.SignerID = peer.signerID

	// The expected REASON is asserted beside the refusal, and it is what makes
	// each case isolating: an unexpected bundle is also refused by the
	// fingerprint check further down (the zero participant pins no fingerprint
	// at all), so a test that only asserted "refused" would pass with the
	// membership check removed.
	cases := []struct {
		name     string
		answered []pairing.SignerBundle
		reason   string
	}{
		{name: "a missing peer", answered: nil, reason: "answered nothing for signer"},
		{
			name:     "an unexpected signer",
			answered: []pairing.SignerBundle{peer.bundle, stranger.bundle},
			reason:   "which this attempt does not expect",
		},
		{
			name:     "one signer answered twice",
			answered: []pairing.SignerBundle{peer.bundle, peer.bundle},
			reason:   "more than once",
		},
		{
			name:     "a swapped encryption key",
			answered: []pairing.SignerBundle{swappedEncryption},
			reason:   "encryption key for signer",
		},
		{
			name:     "a swapped identity key",
			answered: []pairing.SignerBundle{swappedIdentity},
			reason:   "identity key for signer",
		},
		{
			name:     "another signer's keys entirely",
			answered: []pairing.SignerBundle{impersonated},
			reason:   "identity key for signer",
		},
		{
			name:     "this signer's own id answered",
			answered: []pairing.SignerBundle{peer.bundle, self.bundle},
			reason:   "which this attempt does not expect",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			roster, err := pairing.VerifyRoster(expected, self.signerID, tc.answered)

			require.Nil(t, roster, "a refused answer must yield no keys at all")
			require.ErrorIs(t, err, pairing.ErrRosterUntrusted)
			require.ErrorIs(t, err, errorz.CeremonyPublicKeyMismatch)
			require.Contains(t, err.Error(), tc.reason)
		})
	}
}

// The refusal names the signer and nothing else. Both keys are public, so the
// rule is not secrecy: an operator acts on the id, and a message quoting hex
// strings is one nobody reads.
func TestARosterRefusalNamesTheSignerAndNoKeyBytes(t *testing.T) {
	t.Parallel()

	self, peer, stranger := newParty(t), newParty(t), newParty(t)
	swapped := peer.bundle
	swapped.IdentityPublicKey = stranger.bundle.IdentityPublicKey

	_, err := pairing.VerifyRoster(
		[]artifacts.Participant{self.participant, peer.participant},
		self.signerID,
		[]pairing.SignerBundle{swapped},
	)
	require.Error(t, err)

	require.Contains(t, err.Error(), peer.signerID.String())
	require.NotContains(t, err.Error(), string(peer.participant.IdentityKeyFingerprint))
}
