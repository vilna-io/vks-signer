package envelope

import (
	"io"

	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/identity"
)

// restorePartKind is the kind SealRestorePart and OpenRestorePart speak:
// signed under canonical.DomainRestorePartEnvelope, with restorePartInfo as
// the HPKE info.
func restorePartKind() kind {
	return kind{signDomain: canonical.DomainRestorePartEnvelope, info: restorePartInfo}
}

// restorePartInfo is the HPKE info of a restore part: the canonical
// encoding of the String canonical.DomainRestorePartEnvelope followed by
// the Nested header canonical encoding.
func restorePartInfo(headerCanonical []byte) []byte {
	return canonical.New().
		String(string(canonical.DomainRestorePartEnvelope)).
		Nested(headerCanonical).
		Finish()
}

// SealRestorePart is Seal for a restore part: a participant's decryption
// part of a share backup, sealed to the holder of the seat being restored.
// The header, HPKE suite, AAD (the header's canonical encoding), plaintext
// bound and errors are Seal's. Two things differ, so that a restore part and
// a round message can never be taken for each other even when their headers
// are identical:
//
//   - the sender signature is made under canonical.DomainRestorePartEnvelope
//     instead of canonical.DomainRelayEnvelope, so Open refuses a restore part
//     and OpenRestorePart refuses a round message, both with
//     ErrSignatureInvalid and before any decryption;
//   - the HPKE info is the canonical encoding of the String
//     canonical.DomainRestorePartEnvelope followed by the Nested header
//     canonical encoding, instead of the header encoding alone, so a
//     ciphertext made for one kind does not decrypt as the other even under
//     a signature of the other kind's domain.
//
// The envelope binds the header fields, the recipient's encryption key and
// the ciphertext; it does not name a vault, a seat or a backup. Those are
// bound by the signed artifact that carries the envelope, which callers
// verify before relying on what it contains. rand is unused for the reason
// Seal gives.
func SealRestorePart(rand io.Reader, h Header, senderIdentity identity.PrivateKey,
	recipient EncryptionPublicKey, plaintext []byte,
) (*Envelope, error) {
	_ = rand // see Seal's doc comment

	return sealKind(h, senderIdentity, recipient, plaintext, restorePartKind())
}

// OpenRestorePart is Open for an envelope SealRestorePart made: it refuses
// a nil envelope (ErrMalformed) and an unsupported header
// (ErrUnsupportedVersion), verifies the sender signature under
// canonical.DomainRestorePartEnvelope (ErrSignatureInvalid, before any
// decryption), and then decrypts with the restore-part HPKE info. A wrong
// recipient key, a tampered header and a tampered ciphertext all give the
// same ErrDecryptionFailed with no detail.
//
// Like Open, it reads no clock and remembers no message ids: expiry, replay
// and whether this part belongs to the restore the caller is running are the
// caller's to check, from the artifact that carries the envelope.
func OpenRestorePart(env *Envelope, senderIdentity identity.PublicKey, recipientKey EncryptionPrivateKey,
) ([]byte, error) {
	return openKind(env, senderIdentity, recipientKey, restorePartKind())
}
