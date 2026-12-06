package pairing

import (
	"errors"
	"fmt"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/envelope"
	"github.com/vilna-io/vks-core/identity"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// The Hub is untrusted, and ResolveSigners is discovery through it rather than
// a source of key trust. What makes an answer
// usable is the accepted vault manifest: it names exactly who takes
// part and pins BOTH of each participant's public-key fingerprints, so a key
// the Hub returns is trusted only once it reproduces the fingerprint this
// signer already committed to.

// SignerBundle is one peer's public keys exactly as an untrusted Hub answered.
// Nothing reads these fields before VerifyRoster has approved them.
type SignerBundle struct {
	SignerID            ids.SignerID
	IdentityPublicKey   identity.PublicKey
	EncryptionPublicKey envelope.EncryptionPublicKey
}

// Peer is one participant's verified key pair: the identity key a peer's
// envelope signature is checked under, and the encryption key an envelope to
// that peer is sealed to.
type Peer struct {
	IdentityPublicKey   identity.PublicKey
	EncryptionPublicKey envelope.EncryptionPublicKey
}

// Roster is one attempt's verified peer set, excluding this signer.
// It is attempt-local and must not become a persisted peer catalogue.
type Roster map[ids.SignerID]Peer

// VerifyRoster checks an untrusted peer response against the accepted manifest's
// participants for one attempt: the full roster for key generation or the
// selected signing quorum. This signer's keys come from local custody.
//
// Unexpected, duplicate, or missing peers and either fingerprint mismatch
// refuse the attempt with PUBLIC_KEY_MISMATCH before any MPC frame is sent.
// Both fingerprints matter: identity keys authenticate senders, while encryption
// keys determine who can read outgoing messages.
func VerifyRoster(
	expected []artifacts.Participant,
	self ids.SignerID,
	answered []SignerBundle,
) (Roster, error) {
	wanted := peersOf(expected, self)

	roster := make(Roster, len(wanted))

	for _, bundle := range answered {
		err := admitBundle(roster, wanted, bundle)
		if err != nil {
			return nil, err
		}
	}

	for id := range wanted {
		if _, resolved := roster[id]; !resolved {
			return nil, untrusted("the Hub answered nothing for signer %s, which this attempt expects", id)
		}
	}

	return roster, nil
}

// peersOf is the expected set with this signer dropped from it: its own keys
// are already loaded and are never taken from a Hub.
func peersOf(expected []artifacts.Participant, self ids.SignerID) map[ids.SignerID]artifacts.Participant {
	wanted := make(map[ids.SignerID]artifacts.Participant, len(expected))

	for _, participant := range expected {
		id := ids.SignerID(participant.SignerID)
		if id == self {
			continue
		}

		wanted[id] = participant
	}

	return wanted
}

// admitBundle places one answered bundle into the roster, or refuses it.
func admitBundle(
	roster Roster, wanted map[ids.SignerID]artifacts.Participant, bundle SignerBundle,
) error {
	participant, ok := wanted[bundle.SignerID]
	if !ok {
		return untrusted("the Hub answered with signer %s, which this attempt does not expect",
			bundle.SignerID)
	}

	if _, duplicate := roster[bundle.SignerID]; duplicate {
		return untrusted("the Hub answered for signer %s more than once", bundle.SignerID)
	}

	peer, err := verifyBundle(participant, bundle)
	if err != nil {
		return err
	}

	roster[bundle.SignerID] = peer

	return nil
}

// verifyBundle checks one bundle's two keys against the two fingerprints the
// vault manifest pinned. The keys are trusted only after they reproduce them.
func verifyBundle(participant artifacts.Participant, bundle SignerBundle) (Peer, error) {
	var none Peer

	identityKey := bundle.IdentityPublicKey
	if identityKey.Fingerprint() != participant.IdentityKeyFingerprint {
		return none, untrusted(
			"the Hub's identity key for signer %s does not reproduce the vault manifest's fingerprint",
			bundle.SignerID)
	}

	encryptionKey := bundle.EncryptionPublicKey
	if encryptionKey.Fingerprint() != participant.EncryptionKeyFingerprint {
		return none, untrusted(
			"the Hub's encryption key for signer %s does not reproduce the vault manifest's fingerprint",
			bundle.SignerID)
	}

	return Peer{IdentityPublicKey: identityKey, EncryptionPublicKey: encryptionKey}, nil
}

// untrusted builds the one refusal this file produces. No key bytes are named:
// both keys are public, and what an operator acts on is the signer id — a
// message quoting two 32-byte hex strings is one nobody reads.
//
// It carries two identities: ErrRosterUntrusted, which every caller in this
// tree already branches on, and errorz.CeremonyPublicKeyMismatch, the shared
// classification workers/announcementresponder's native-execution table reads without
// importing this package's own sentinel.
func untrusted(format string, args ...any) error {
	return werr.Wrapf(
		errors.Join(ErrRosterUntrusted, errorz.CeremonyPublicKeyMismatch),
		"%s",
		fmt.Sprintf(format, args...),
	)
}
