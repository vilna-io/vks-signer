package artifacts

import (
	"crypto/ed25519"
	"fmt"
	"io"
	"slices"

	"github.com/google/uuid"

	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/envelope"
	"github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/protocol"
)

// The layouts of the restore artifacts this package produces and accepts,
// and the bound of a restore part's plaintext.
const (
	ShareRestorePartVersion        uint64 = 1
	ShareRestoreAttestationVersion uint64 = 1
	// MaxRestorePartBytes is the longest decryption part a restore part may
	// seal. Measured parts are 32 bytes.
	MaxRestorePartBytes = 1024
)

// Shape of the envelope a restore part carries.
const (
	restoreEncapsulationBytes   = 32
	restoreAEADTagBytes         = 16
	restoreSenderSignatureBytes = ed25519.SignatureSize
	// maxRestorePartEnvelopeBytes bounds the encoded envelope field before
	// the decoder looks inside it: a header of a few hundred bytes, the
	// encapsulation, at most MaxRestorePartBytes plus the tag of ciphertext
	// and the signature fit with room to spare.
	maxRestorePartEnvelopeBytes = 4096
)

// RestoreRefusal is why an issuer refuses to send its part of a restore.
// The issuer evaluates the conditions in the order the constants are
// declared, before decrypting anything, and the first that holds gives the
// code. "The version" is the issuer's current final vault version; "the
// base certificate" is the account certificate the restore starts from:
// the issuer's current one or, for an issuer that does not hold the
// account's state, the certificate the request carries, verified and on its
// chain. This package cannot evaluate the conditions, since they read the
// issuer's own state; it fixes their names and meaning.
type RestoreRefusal string

const (
	// RestoreRefusalVersionNotCurrent: the request's account manifest does
	// not name the hash of the version, or the account does not belong to
	// the version's vault.
	RestoreRefusalVersionNotCurrent RestoreRefusal = "version_not_current"
	// RestoreRefusalNoSeat: the issuer holds no seat in the version.
	RestoreRefusalNoSeat RestoreRefusal = "no_seat"
	// RestoreRefusalHolderUnchanged: the holder of the requested seat in the
	// version is the holder of that seat in the base certificate.
	RestoreRefusalHolderUnchanged RestoreRefusal = "holder_unchanged"
	// RestoreRefusalHolderNotEligible: the version has no such seat, or its
	// holder appears in the issuer's chain of versions on another seat or
	// non-contiguously up to the version, or is among the participants the
	// issuer has seen removed.
	RestoreRefusalHolderNotEligible RestoreRefusal = "holder_not_eligible"
	// RestoreRefusalCopyUnknown: the issuer holds no verified copy of that
	// seat of that account.
	RestoreRefusalCopyUnknown RestoreRefusal = "copy_unknown"
	// RestoreRefusalCopyMismatch: the requested backup hash is the hash of
	// none of the issuer's stored copies of that seat, or the label the
	// issuer derives with BackupLabel from the request's vault, account and
	// seat and the stored copy's vault and key set hashes differs from the
	// stored copy's Label.
	RestoreRefusalCopyMismatch RestoreRefusal = "copy_mismatch"
	// RestoreRefusalNotALeaf: the issuer does not hold the recovery key
	// issue named for its own seat in the copy's recovery key set.
	RestoreRefusalNotALeaf RestoreRefusal = "not_a_leaf"
)

// restoreRefusals lists every RestoreRefusal in evaluation order.
func restoreRefusals() []RestoreRefusal {
	return []RestoreRefusal{
		RestoreRefusalVersionNotCurrent,
		RestoreRefusalNoSeat,
		RestoreRefusalHolderUnchanged,
		RestoreRefusalHolderNotEligible,
		RestoreRefusalCopyUnknown,
		RestoreRefusalCopyMismatch,
		RestoreRefusalNotALeaf,
	}
}

// ShareRestorePart is an issuer's signed answer to a request to help
// restore a seat's share: either its decryption part of the seat's share
// backup, sealed so that only the seat's new holder can open it, or a
// refusal.
//
// The artifact's signature binds the vault, the account, the new account
// manifest and key epoch, the seat, the restore attempt, the backup, the
// issuer and the recipient to the envelope bytes; the envelope's own
// signature binds its header and ciphertext, and its encryption the
// recipient's key.
type ShareRestorePart struct {
	Version   uint64
	VaultID   uuid.UUID
	AccountID uuid.UUID
	// AccountManifestHash is the hash of the account's new manifest, the
	// one the restored share will belong to.
	AccountManifestHash string
	// KeyEpoch is the account's new key epoch.
	KeyEpoch uint64
	// Seat is the seat being restored.
	Seat      string
	AttemptID uuid.UUID
	// BackupHash is the Hash of the share backup the part decrypts.
	BackupHash     string
	IssuerSignerID uuid.UUID
	// RecipientSignerID is the seat's holder in the issuer's version; nil
	// on a refusal.
	RecipientSignerID uuid.UUID
	// Refusal is empty when Part is present.
	Refusal RestoreRefusal
	// Part is the sealed decryption part; nil on a refusal.
	Part              *envelope.Envelope
	CreatedAtUnixMs   int64
	IdentitySignature []byte
}

// RestorePartSeal is what NewShareRestorePart seals with.
type RestorePartSeal struct {
	// Version is the issuer's current final vault version.
	Version VaultManifest
	// Recipient must have the encryption fingerprint Version records for the
	// holder of the part's seat.
	Recipient envelope.EncryptionPublicKey
	// Suite is the account manifest's suite.
	Suite protocol.Suite
	// MessageID is fresh and non-nil.
	MessageID uuid.UUID
	// ExpiresAtUnixMs is the request's attempt deadline, after the part's
	// creation.
	ExpiresAtUnixMs int64
	// Partial is the decryption part, 1 to MaxRestorePartBytes bytes. It
	// is sealed and not retained.
	Partial []byte
}

// NewShareRestorePart seals seal.Partial to the holder of p.Seat in
// seal.Version and signs the part. Version, RecipientSignerID, Part and
// IdentitySignature are the constructor's own: RecipientSignerID is the
// holder's SignerID in seal.Version, whatever p carries. The envelope
// header carries MessageID seal.MessageID, the part's account, account
// manifest hash, key epoch and attempt, Suite seal.Suite, the issuer as
// sender and the derived recipient, Round and Sequence 0, the part's
// CreatedAtUnixMs and ExpiresAtUnixMs seal.ExpiresAtUnixMs.
//
// It refuses with ErrInvalid, before sealing: seal.Version failing Validate
// (ErrUnsupported for an unknown layout) or of a vault other than
// p.VaultID; p.Seat not a seat of seal.Version; p.IssuerSignerID holding no
// seat of seal.Version or holding p.Seat itself; priv whose public key does
// not have the identity fingerprint seal.Version records for the issuer;
// seal.Recipient whose Fingerprint differs from the holder's encryption
// fingerprint; seal.Partial empty or longer than MaxRestorePartBytes; a
// non-empty p.Refusal; and every other value Verify refuses.
//
// It proves only that the part is sealed to the key the issuer's version
// records for the seat's holder. Whether the issuer should answer at all is
// the RestoreRefusal conditions, which the caller evaluates first.
//
// It seals to the encryption key seal.Version records for the seat's
// holder and cannot tell a version the caller has accepted from one handed
// to it. The caller must pass its own current accepted version of the vault,
// never a version received together with the request: that would let
// whoever sent the request choose the key the part is sealed to.
func NewShareRestorePart(rand io.Reader, priv identity.PrivateKey, p ShareRestorePart, seal RestorePartSeal,
) (*ShareRestorePart, error) {
	holder, err := checkRestoreSeal(priv, p, seal)
	if err != nil {
		return nil, err
	}

	p.Version = ShareRestorePartVersion
	p.RecipientSignerID = holder.SignerID
	p.Part = nil
	p.IdentitySignature = nil

	header := envelope.Header{
		Version:             0,
		ProtocolVersion:     0,
		MessageID:           seal.MessageID,
		AccountID:           p.AccountID,
		AccountManifestHash: p.AccountManifestHash,
		KeyEpoch:            p.KeyEpoch,
		AttemptID:           p.AttemptID,
		Suite:               seal.Suite,
		SenderSignerID:      p.IssuerSignerID,
		RecipientSignerID:   p.RecipientSignerID,
		Round:               0,
		Sequence:            0,
		CreatedAtUnixMs:     p.CreatedAtUnixMs,
		ExpiresAtUnixMs:     seal.ExpiresAtUnixMs,
	}

	err = p.checkBinding()
	if err != nil {
		return nil, err
	}

	err = p.checkHeaderFilling(header)
	if err != nil {
		return nil, err
	}

	env, err := envelope.SealRestorePart(rand, header, priv, seal.Recipient, seal.Partial)
	if err != nil {
		return nil, fmt.Errorf("%w: sealing the restore part: %w", ErrInvalid, err)
	}

	p.Part = env

	return signRestorePart(priv, p)
}

// NewShareRestoreRefusal signs p as a refusal. Version and
// IdentitySignature are the constructor's own. It refuses with ErrInvalid,
// before signing, every value Verify refuses, in particular an empty or
// unknown Refusal, a Part and a non-nil RecipientSignerID.
func NewShareRestoreRefusal(priv identity.PrivateKey, p ShareRestorePart) (*ShareRestorePart, error) {
	if p.Refusal == "" {
		return nil, fmt.Errorf("%w: a restore refusal needs a refusal code", ErrInvalid)
	}

	p.Version = ShareRestorePartVersion
	p.IdentitySignature = nil

	return signRestorePart(priv, p)
}

// signRestorePart validates p and signs it.
func signRestorePart(priv identity.PrivateKey, p ShareRestorePart) (*ShareRestorePart, error) {
	err := p.validateFields()
	if err != nil {
		return nil, err
	}

	sig, err := identity.Sign(priv, canonical.DomainShareRestorePart, p.Canonical())
	if err != nil {
		return nil, fmt.Errorf("%w: signing restore part: %w", ErrInvalid, err)
	}

	p.IdentitySignature = sig

	return &p, nil
}

// checkRestoreSeal applies NewShareRestorePart's refusals that need the
// issuer's version, its key and the seal, and returns the seat's holder.
func checkRestoreSeal(priv identity.PrivateKey, p ShareRestorePart, seal RestorePartSeal) (Participant, error) {
	var none Participant

	parties, err := restoreSealParties(p, seal.Version)
	if err != nil {
		return none, err
	}

	holder, issuer := parties.holder, parties.issuer

	issuerPub, err := identityPublicOf(priv)
	if err != nil {
		return none, err
	}

	if issuerPub.Fingerprint() != issuer.IdentityKeyFingerprint {
		return none, fmt.Errorf("%w: the issuer identity key is not the one the vault version records for %s",
			ErrInvalid, p.IssuerSignerID)
	}

	if seal.Recipient.Fingerprint() != holder.EncryptionKeyFingerprint {
		return none, fmt.Errorf("%w: the recipient encryption key is not the one the vault version records for %s",
			ErrInvalid, holder.SignerID)
	}

	if len(seal.Partial) == 0 || len(seal.Partial) > MaxRestorePartBytes {
		return none, fmt.Errorf("%w: the decryption part has %d bytes, want 1 to %d",
			ErrInvalid, len(seal.Partial), MaxRestorePartBytes)
	}

	if p.Refusal != "" {
		return none, fmt.Errorf("%w: a sealed restore part carries no refusal", ErrInvalid)
	}

	return holder, nil
}

// sealParties are the two participants a restore part is sealed between.
type sealParties struct {
	holder Participant
	issuer Participant
}

// restoreSealParties returns the holder of p.Seat and the issuer in
// version, refusing a version that fails Validate or is of another vault, a
// seat version lacks, an issuer holding no seat of version and an issuer
// holding p.Seat.
func restoreSealParties(p ShareRestorePart, version VaultManifest) (sealParties, error) {
	var none sealParties

	err := version.Validate()
	if err != nil {
		return none, err
	}

	if version.VaultID != p.VaultID {
		return none, fmt.Errorf("%w: the vault version belongs to another vault than the restore part", ErrInvalid)
	}

	holder, ok := version.HolderOf(p.Seat)
	if !ok {
		return none, fmt.Errorf("%w: seat %q is not a seat of the vault version", ErrInvalid, p.Seat)
	}

	issuer, ok := participantByID(version, p.IssuerSignerID)
	if !ok {
		return none, fmt.Errorf("%w: issuer %s holds no seat of the vault version", ErrInvalid, p.IssuerSignerID)
	}

	if issuer.SignerID == holder.SignerID {
		return none, fmt.Errorf("%w: issuer %s holds the seat being restored", ErrInvalid, p.IssuerSignerID)
	}

	return sealParties{holder: holder, issuer: issuer}, nil
}

// identityPublicOf returns the public key of priv, refusing a malformed
// private key with ErrInvalid.
func identityPublicOf(priv identity.PrivateKey) (identity.PublicKey, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: the identity private key is malformed", ErrInvalid)
	}

	pub, ok := ed25519.PrivateKey(priv).Public().(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("%w: the identity private key has no Ed25519 public key", ErrInvalid)
	}

	return identity.PublicKey(pub), nil
}

// Canonical returns p's canonical encoding without IdentitySignature, which
// stands over these bytes: Uint64 Version, Bytes VaultID, Bytes AccountID,
// String AccountManifestHash, Uint64 KeyEpoch, String Seat, Bytes
// AttemptID, String BackupHash, Bytes IssuerSignerID, Bytes
// RecipientSignerID, String Refusal, Bytes part, Int64 CreatedAtUnixMs.
// part is empty on a refusal and otherwise the canonical encoding of the
// Nested envelope header encoding, Bytes Encapsulation, Bytes Ciphertext and
// Bytes SenderSignature.
func (p *ShareRestorePart) Canonical() []byte {
	return canonical.New().
		Uint64(p.Version).
		Bytes(p.VaultID[:]).
		Bytes(p.AccountID[:]).
		String(p.AccountManifestHash).
		Uint64(p.KeyEpoch).
		String(p.Seat).
		Bytes(p.AttemptID[:]).
		String(p.BackupHash).
		Bytes(p.IssuerSignerID[:]).
		Bytes(p.RecipientSignerID[:]).
		String(string(p.Refusal)).
		Bytes(encodeRestoreEnvelope(p.Part)).
		Int64(p.CreatedAtUnixMs).
		Finish()
}

// encodeRestoreEnvelope is the part field of ShareRestorePart.Canonical.
func encodeRestoreEnvelope(env *envelope.Envelope) []byte {
	if env == nil {
		return nil
	}

	return canonical.New().
		Nested(env.Header.Canonical()).
		Bytes(env.Encapsulation).
		Bytes(env.Ciphertext).
		Bytes(env.SenderSignature).
		Finish()
}

// Verify checks, in this order: the layout (ErrUnsupported); a non-nil
// vault, account, attempt and issuer id; a key epoch of at least 1, since a
// restore continues a certificate and an account's first certificate is at
// epoch 0; well-formed account manifest and backup hashes; a valid seat name; that exactly one of a known refusal and
// a part is present; for a refusal, a nil recipient; for a part, a non-nil
// recipient other than the issuer, an envelope header of the supported
// layout and signer protocol (ErrUnsupported otherwise, as
// DecodeShareRestorePart reports it) filled exactly as NewShareRestorePart fills it
// (see there), an encapsulation of 32 bytes, a ciphertext of 17 to
// MaxRestorePartBytes+16 bytes and a 64-byte sender signature; and that
// p.IdentitySignature stands over p.Canonical() under issuer
// (ErrSignatureInvalid). Shape and content failures, and a nil p, wrap
// ErrInvalid.
//
// Verify does not open the envelope, so it does not check the envelope's
// own signature; Open does. It does not establish that issuer is the
// issuer's key, that the issuer and the recipient hold the seats they
// claim, or that the part belongs to the caller's restore:
// RestoreContext.CheckParts does all three.
func (p *ShareRestorePart) Verify(issuer identity.PublicKey) error {
	if p == nil {
		return fmt.Errorf("%w: no restore part", ErrInvalid)
	}

	if p.Version != ShareRestorePartVersion {
		return fmt.Errorf("%w: restore part version %d, want %d", ErrUnsupported, p.Version, ShareRestorePartVersion)
	}

	err := p.validateFields()
	if err != nil {
		return err
	}

	err = identity.Verify(issuer, canonical.DomainShareRestorePart, p.Canonical(), p.IdentitySignature)
	if err != nil {
		return fmt.Errorf("%w: verifying restore part: %w", ErrSignatureInvalid, err)
	}

	return nil
}

// Open runs Verify under issuer, refuses a refusal (ErrInvalid), and then
// opens the envelope with envelope.OpenRestorePart under issuer and
// recipient, returning the decryption part. Envelope failures keep their
// envelope error: envelope.ErrSignatureInvalid for an envelope not sealed
// as a restore part by issuer (a round message among them),
// envelope.ErrDecryptionFailed, with no detail, for a wrong recipient key or
// a tampered ciphertext. The decryption part is returned to the caller and
// not retained; no error carries it.
//
// Open proves that issuer sealed this part to recipient's key for the
// header it carries. Callers pass an issuer key they authenticated (as
// CheckParts does) and check the part against their restore with CheckParts
// before using the result. It reads no clock: the header's expiry is the
// caller's to enforce.
func (p *ShareRestorePart) Open(issuer identity.PublicKey, recipient envelope.EncryptionPrivateKey) ([]byte, error) {
	err := p.Verify(issuer)
	if err != nil {
		return nil, err
	}

	if p.Refusal != "" {
		return nil, fmt.Errorf("%w: a restore refusal carries no part to open", ErrInvalid)
	}

	partial, err := envelope.OpenRestorePart(p.Part, issuer, recipient)
	if err != nil {
		return nil, fmt.Errorf("opening the restore part: %w", err)
	}

	return partial, nil
}

// validateFields applies every rule of Verify except the layout and the
// signature.
func (p *ShareRestorePart) validateFields() error {
	err := p.checkBinding()
	if err != nil {
		return err
	}

	switch {
	case p.Refusal != "" && p.Part != nil:
		return fmt.Errorf("%w: a restore part carries both a refusal and a part", ErrInvalid)
	case p.Refusal == "" && p.Part == nil:
		return fmt.Errorf("%w: a restore part carries neither a refusal nor a part", ErrInvalid)
	case p.Refusal != "":
		return p.checkRefusal()
	}

	return p.checkEnvelope()
}

// checkBinding checks the identifiers and hashes every restore part
// carries.
func (p *ShareRestorePart) checkBinding() error {
	switch {
	case p.VaultID == uuid.Nil:
		return fmt.Errorf("%w: restore part vault_id is required", ErrInvalid)
	case p.AccountID == uuid.Nil:
		return fmt.Errorf("%w: restore part account_id is required", ErrInvalid)
	case p.AttemptID == uuid.Nil:
		return fmt.Errorf("%w: restore part attempt_id is required", ErrInvalid)
	case p.IssuerSignerID == uuid.Nil:
		return fmt.Errorf("%w: restore part issuer_signer_id is required", ErrInvalid)
	case p.KeyEpoch == 0:
		return fmt.Errorf("%w: restore part key_epoch 0 is the epoch of an account's first certificate", ErrInvalid)
	case !validCanonicalHash(p.AccountManifestHash):
		return fmt.Errorf("%w: restore part account_manifest_hash is not a well-formed hash", ErrInvalid)
	case !validCanonicalHash(p.BackupHash):
		return fmt.Errorf("%w: restore part backup_hash is not a well-formed hash", ErrInvalid)
	}

	return ValidateSeat(p.Seat)
}

// checkRefusal checks a refusal: a known code and no recipient.
func (p *ShareRestorePart) checkRefusal() error {
	if !slices.Contains(restoreRefusals(), p.Refusal) {
		return fmt.Errorf("%w: restore refusal %q is not a known code", ErrInvalid, p.Refusal)
	}

	if p.RecipientSignerID != uuid.Nil {
		return fmt.Errorf("%w: a restore refusal names no recipient", ErrInvalid)
	}

	return nil
}

// checkEnvelope checks a part: its recipient, its header and the lengths of
// its envelope's byte fields.
func (p *ShareRestorePart) checkEnvelope() error {
	if p.RecipientSignerID == uuid.Nil {
		return fmt.Errorf("%w: a restore part names its recipient", ErrInvalid)
	}

	if p.RecipientSignerID == p.IssuerSignerID {
		return fmt.Errorf("%w: a restore part is not sealed to its own issuer", ErrInvalid)
	}

	h := p.Part.Header
	if h.Version != envelope.HeaderVersion || !protocol.SupportsSignerProtocol(h.ProtocolVersion) {
		return fmt.Errorf("%w: restore part envelope header layout %d protocol %d",
			ErrUnsupported, h.Version, h.ProtocolVersion)
	}

	err := p.checkHeaderFilling(h)
	if err != nil {
		return err
	}

	env := p.Part

	switch {
	case len(env.Encapsulation) != restoreEncapsulationBytes:
		return fmt.Errorf("%w: restore part encapsulation has %d bytes, want %d",
			ErrInvalid, len(env.Encapsulation), restoreEncapsulationBytes)
	case len(env.Ciphertext) <= restoreAEADTagBytes || len(env.Ciphertext) > MaxRestorePartBytes+restoreAEADTagBytes:
		return fmt.Errorf("%w: restore part ciphertext has %d bytes, want %d to %d",
			ErrInvalid, len(env.Ciphertext), restoreAEADTagBytes+1, MaxRestorePartBytes+restoreAEADTagBytes)
	case len(env.SenderSignature) != restoreSenderSignatureBytes:
		return fmt.Errorf("%w: restore part sender signature has %d bytes, want %d",
			ErrInvalid, len(env.SenderSignature), restoreSenderSignatureBytes)
	}

	return nil
}

// checkHeaderFilling refuses an envelope header that is not filled from p
// as NewShareRestorePart fills it. The layout fields are not compared.
func (p *ShareRestorePart) checkHeaderFilling(h envelope.Header) error {
	switch {
	case h.MessageID == uuid.Nil:
		return fmt.Errorf("%w: restore part message_id is required", ErrInvalid)
	case h.AccountID != p.AccountID:
		return fmt.Errorf("%w: restore part header names another account", ErrInvalid)
	case h.AccountManifestHash != p.AccountManifestHash:
		return fmt.Errorf("%w: restore part header names another account manifest", ErrInvalid)
	case h.KeyEpoch != p.KeyEpoch:
		return fmt.Errorf("%w: restore part header names another key epoch", ErrInvalid)
	case h.AttemptID != p.AttemptID:
		return fmt.Errorf("%w: restore part header names another attempt", ErrInvalid)
	}

	return p.checkHeaderRouting(h)
}

// checkHeaderRouting is the second half of checkHeaderFilling: the suite,
// the two parties, the counters and the times.
func (p *ShareRestorePart) checkHeaderRouting(h envelope.Header) error {
	switch {
	case !h.Suite.IsValid():
		return fmt.Errorf("%w: restore part header suite %q is not a known suite", ErrInvalid, h.Suite)
	case h.SenderSignerID != p.IssuerSignerID:
		return fmt.Errorf("%w: restore part header sender is not the issuer", ErrInvalid)
	case h.RecipientSignerID != p.RecipientSignerID:
		return fmt.Errorf("%w: restore part header recipient is not the part's recipient", ErrInvalid)
	case h.Round != 0 || h.Sequence != 0:
		return fmt.Errorf("%w: restore part header round and sequence must be 0", ErrInvalid)
	case h.CreatedAtUnixMs != p.CreatedAtUnixMs:
		return fmt.Errorf("%w: restore part header creation time is not the part's", ErrInvalid)
	case h.ExpiresAtUnixMs <= h.CreatedAtUnixMs:
		return fmt.Errorf("%w: restore part header expires at or before its creation", ErrInvalid)
	}

	return nil
}
