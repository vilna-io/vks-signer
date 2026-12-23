// Package envelope encrypts MPC round messages, and the restore parts that
// help restore a seat's share, with HPKE and authenticates their headers and
// ciphertext with Ed25519. Open and OpenRestorePart verify the sender's
// signature before decrypting; the two kinds use separate signature domains
// and HPKE info, so neither opens as the other. Callers enforce expiration
// and replay protection.
package envelope

import (
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"

	"github.com/google/uuid"

	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/protocol"
)

// The package's error classes. Open's three are kept apart on purpose: a
// signature that does not verify, a header layout nobody speaks and a
// payload that will not decrypt are three different things for the party
// that has to decide whether to drop the message, end the session or end
// the process.
//
// There is deliberately no replay error here. Whether a MessageID has been
// seen before is state this package does not have -- like the expiry check,
// it belongs to the hub and the signer (see Open's own doc comment).
var (
	// ErrMalformed is every shape refusal: a header that does not decode, a
	// key that will not parse, a plaintext over MaxPlaintextSize.
	ErrMalformed = errors.New("envelope is malformed")

	// ErrUnsupportedVersion means the header layout version or the signer
	// protocol version is not one this package speaks.
	ErrUnsupportedVersion = errors.New("envelope version is unsupported")

	// ErrSignatureInvalid means the sender's signature over the envelope
	// does not verify. Open checks it before decrypting anything.
	ErrSignatureInvalid = errors.New("envelope signature does not verify")

	// ErrDecryptionFailed means HPKE refused: the wrong recipient key, a
	// tampered header (it is the AAD), or a tampered ciphertext. The three
	// are indistinguishable by construction and must stay so.
	ErrDecryptionFailed = errors.New("envelope payload did not decrypt")

	// ErrBackend means a primitive this package calls failed -- reading
	// randomness, constructing a key, HPKE setup. It is this process
	// failing, not its peer.
	ErrBackend = errors.New("envelope backend failure")

	// ErrKeyNotSerialisable is what EncryptionPrivateKey.MarshalJSON always
	// returns; see its doc comment.
	ErrKeyNotSerialisable = errors.New("envelope.EncryptionPrivateKey must never be serialised")
)

// HeaderVersion is the only Header.Version this package produces.
const HeaderVersion uint64 = 1

// MaxPlaintextSize is the largest plaintext Seal accepts, in bytes: 4 MiB.
// Transport adapters must separately bound incoming messages before decoding.
const MaxPlaintextSize = 4 << 20

// Header identifies a message's account, attempt, round, sequence, sender,
// recipient, manifest, key epoch and suite. Every field is authenticated by
// Envelope.SenderSignature before Open decrypts the ciphertext.
type Header struct {
	Version             uint64
	ProtocolVersion     protocol.SignerProtocolVersion
	MessageID           uuid.UUID
	AccountID           uuid.UUID
	AccountManifestHash string
	KeyEpoch            uint64
	AttemptID           uuid.UUID
	Suite               protocol.Suite
	SenderSignerID      uuid.UUID
	RecipientSignerID   uuid.UUID
	Round               uint64
	Sequence            uint64
	// CreatedAtUnixMs is when the sender sealed this envelope. The relay
	// contract projects the same value under a different name --
	// vks.relay.v1.RelayEnvelope.issued_at_unix_ms, beside
	// expires_at_unix_ms, which kept its -- so a hub validating the
	// projection against header_canonical compares these two fields. The
	// names diverge; the value does not.
	CreatedAtUnixMs int64
	ExpiresAtUnixMs int64
}

// Envelope is what actually crosses the hub: a Header, the HPKE
// encapsulated key and ciphertext, and a signature over all three. The hub
// stores and forwards this struct without ever holding a key that could
// decrypt Ciphertext or forge SenderSignature.
type Envelope struct {
	Header          Header
	Encapsulation   []byte
	Ciphertext      []byte
	SenderSignature []byte
}

// EncryptionPublicKey is a raw X25519 public key: 32 bytes.
type EncryptionPublicKey []byte

// EncryptionPrivateKey is a raw X25519 private key: 32 bytes. It must never
// be logged, marshalled or formatted. Like identity.PrivateKey, it gets that
// by implementing fmt.Stringer, fmt.GoStringer and json.Marshaler on
// purpose, safely, rather than by omission: an unadorned []byte cannot opt
// out of %v or encoding/json by declining an interface -- the absence of a
// String method is exactly what makes %v print the raw bytes, and
// encoding/json would base64-encode the key with no error at all. String and
// GoString return a fixed redaction; MarshalJSON always fails, so an
// accidental serialisation errors loudly instead of silently emitting the
// key. No function in this package returns it in an error.
type EncryptionPrivateKey []byte

// encryptionPrivateKeyRedacted is what EncryptionPrivateKey.String and
// .GoString return in place of the key's bytes.
const encryptionPrivateKeyRedacted = "envelope.EncryptionPrivateKey(redacted)"

// String implements fmt.Stringer with a fixed redaction, so %v and %s never
// print the key's bytes.
func (EncryptionPrivateKey) String() string {
	return encryptionPrivateKeyRedacted
}

// GoString implements fmt.GoStringer with the same redaction, so %#v is safe
// too.
func (EncryptionPrivateKey) GoString() string {
	return encryptionPrivateKeyRedacted
}

// MarshalJSON always fails: encoding/json would otherwise base64-encode the
// raw key bytes with no error at all, since EncryptionPrivateKey is an
// unadorned []byte. Failing here turns an accidental json.Marshal of an
// EncryptionPrivateKey into a loud error instead of a silent leak.
func (EncryptionPrivateKey) MarshalJSON() ([]byte, error) {
	return nil, ErrKeyNotSerialisable
}

// x25519KeySize is the size, in bytes, of a raw X25519 private key -- both
// the seed GenerateEncryptionKey reads from rand and the value
// EncryptionPrivateKey.Bytes() (via crypto/ecdh) returns unchanged.
const x25519KeySize = 32

// GenerateEncryptionKey creates a new X25519 key pair for HPKE. Callers
// outside tests must pass crypto/rand.Reader; a deterministic reader belongs
// only in a test vector.
//
// This reads the key material itself and calls ecdh.NewPrivateKey rather
// than ecdh.Curve.GenerateKey(rand): GenerateKey unconditionally routes its
// reader through crypto/internal/rand.CustomReader, which -- unless the
// process sets the (Go-documented-as-temporary) GODEBUG=cryptocustomrand=1
// -- silently substitutes the internal DRBG and ignores rand entirely, seed
// or not. crypto/ed25519.GenerateKey (identity.Generate's equivalent) has no
// such substitution for a non-nil reader; ecdh's does, unconditionally. Read
// verbatim, this function's own doc comment above -- "a deterministic reader
// belongs only in a test vector" -- would have been false. Confirmed by
// generating the same seed both ways: GenerateKey produced a different
// public key on every run, while NewPrivateKey reproduced byte-for-byte and
// matched an independent derivation with Python's cryptography library.
func GenerateEncryptionKey(rand io.Reader) (EncryptionPublicKey, EncryptionPrivateKey, error) {
	seed := make([]byte, x25519KeySize)

	_, err := io.ReadFull(rand, seed)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: reading X25519 key material: %w", ErrBackend, err)
	}

	priv, err := ecdh.X25519().NewPrivateKey(seed)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: constructing X25519 encryption key: %w", ErrBackend, err)
	}

	return EncryptionPublicKey(priv.PublicKey().Bytes()), EncryptionPrivateKey(priv.Bytes()), nil
}

// Fingerprint returns "sha256:" plus the hex-encoded SHA-256 of the raw
// public key bytes -- the same formula identity.PublicKey.Fingerprint uses,
// so both key kinds are identified the same way wherever a fingerprint is
// logged or recorded in a configuration, regardless of which one it names.
func (p EncryptionPublicKey) Fingerprint() identity.Fingerprint {
	sum := sha256.Sum256(p)

	return identity.Fingerprint("sha256:" + hex.EncodeToString(sum[:]))
}

// Canonical returns h's domain-independent canonical encoding. Field order
// below is the wire format, and matches Header's declaration order.
func (h Header) Canonical() []byte {
	return canonical.New().
		Uint64(h.Version).
		Uint64(uint64(h.ProtocolVersion)).
		Bytes(h.MessageID[:]).
		Bytes(h.AccountID[:]).
		String(h.AccountManifestHash).
		Uint64(h.KeyEpoch).
		Bytes(h.AttemptID[:]).
		String(string(h.Suite)).
		Bytes(h.SenderSignerID[:]).
		Bytes(h.RecipientSignerID[:]).
		Uint64(h.Round).
		Uint64(h.Sequence).
		Int64(h.CreatedAtUnixMs).
		Int64(h.ExpiresAtUnixMs).
		Finish()
}

// DecodeHeader reverses Header.Canonical, allowing routing metadata to be read
// without decrypting the message. Decoding alone does not authenticate a header.
//
// DecodeHeader rejects unsupported header and signer protocol versions, but
// does not compare ExpiresAtUnixMs against a clock. Every error
// canonical.Decoder can return -- a malformed length
// prefix, a wrong field count, trailing bytes -- surfaces here wrapping
// ErrMalformed, matching Decoder's own "no method here panics" contract for
// untrusted input.
func DecodeHeader(canonicalBytes []byte) (Header, error) {
	dec, err := canonical.NewDecoder(canonicalBytes)
	if err != nil {
		return Header{}, fmt.Errorf("%w: decoding an envelope header: %w", ErrMalformed, err)
	}

	var h Header

	err = decodeHeaderRouting(dec, &h)
	if err != nil {
		return Header{}, err
	}

	err = decodeHeaderTiming(dec, &h)
	if err != nil {
		return Header{}, err
	}

	err = dec.Finish()
	if err != nil {
		return Header{}, fmt.Errorf("%w: finishing the header decode: %w", ErrMalformed, err)
	}

	return h, nil
}

// decodeHeaderRouting reads the ten fields Canonical writes first: the
// layout and signer protocol versions, message/account IDs, account
// manifest hash, key epoch, attempt ID, suite, and the two parties -- everything
// but the round/sequence counters and the two timestamps, which
// decodeHeaderTiming reads next. Split from DecodeHeader itself only to
// keep both halves under golangci-lint's cyclomatic complexity ceiling; the
// split point is otherwise arbitrary and carries no meaning of its own.
func decodeHeaderRouting(dec *canonical.Decoder, h *Header) error {
	err := decodeHeaderVersions(dec, h)
	if err != nil {
		return err
	}

	err = decodeHeaderAttempt(dec, h)
	if err != nil {
		return err
	}

	return decodeHeaderParties(dec, h)
}

func decodeHeaderVersions(dec *canonical.Decoder, h *Header) error {
	var err error

	h.Version, err = dec.Uint64()
	if err != nil {
		return fmt.Errorf("%w: reading version: %w", ErrMalformed, err)
	}
	if h.Version != HeaderVersion {
		return fmt.Errorf(
			"%w: envelope header version %d, want %d", ErrUnsupportedVersion, h.Version, HeaderVersion)
	}

	protocolVersion, err := dec.Uint64()
	if err != nil {
		return fmt.Errorf("%w: reading protocol_version: %w", ErrMalformed, err)
	}
	h.ProtocolVersion = protocol.SignerProtocolVersion(protocolVersion)
	if !protocol.SupportsSignerProtocol(h.ProtocolVersion) {
		return fmt.Errorf(
			"%w: signer protocol version %d, supported versions %v",
			ErrUnsupportedVersion,
			h.ProtocolVersion,
			protocol.SignerProtocolVersions(),
		)
	}

	return nil
}

func decodeHeaderAttempt(dec *canonical.Decoder, h *Header) error {
	var err error

	h.MessageID, err = decodeHeaderUUID(dec, "message_id")
	if err != nil {
		return err
	}

	h.AccountID, err = decodeHeaderUUID(dec, "account_id")
	if err != nil {
		return err
	}

	h.AccountManifestHash, err = dec.String()
	if err != nil {
		return fmt.Errorf("%w: reading account_manifest_hash: %w", ErrMalformed, err)
	}

	h.KeyEpoch, err = dec.Uint64()
	if err != nil {
		return fmt.Errorf("%w: reading key_epoch: %w", ErrMalformed, err)
	}

	h.AttemptID, err = decodeHeaderUUID(dec, "attempt_id")
	if err != nil {
		return err
	}

	suite, err := dec.String()
	if err != nil {
		return fmt.Errorf("%w: reading suite: %w", ErrMalformed, err)
	}

	h.Suite = protocol.Suite(suite)

	return nil
}

func decodeHeaderParties(dec *canonical.Decoder, h *Header) error {
	var err error

	h.SenderSignerID, err = decodeHeaderUUID(dec, "sender_signer_id")
	if err != nil {
		return err
	}

	h.RecipientSignerID, err = decodeHeaderUUID(dec, "recipient_signer_id")

	return err
}

// decodeHeaderTiming reads the four fields Canonical writes last: the round
// and sequence counters, then the two millisecond timestamps.
func decodeHeaderTiming(dec *canonical.Decoder, h *Header) error {
	var err error

	h.Round, err = dec.Uint64()
	if err != nil {
		return fmt.Errorf("%w: reading round: %w", ErrMalformed, err)
	}

	h.Sequence, err = dec.Uint64()
	if err != nil {
		return fmt.Errorf("%w: reading sequence: %w", ErrMalformed, err)
	}

	h.CreatedAtUnixMs, err = dec.Int64()
	if err != nil {
		return fmt.Errorf("%w: reading created_at_unix_ms: %w", ErrMalformed, err)
	}

	h.ExpiresAtUnixMs, err = dec.Int64()
	if err != nil {
		return fmt.Errorf("%w: reading expires_at_unix_ms: %w", ErrMalformed, err)
	}

	return nil
}

// decodeHeaderUUID reads the next field as raw bytes and parses it as a
// uuid.UUID, wrapping both the read failure and the parse failure the same
// way -- DecodeHeader calls this five times, once per uuid.UUID field
// Header declares.
func decodeHeaderUUID(dec *canonical.Decoder, field string) (uuid.UUID, error) {
	raw, err := dec.Bytes()
	if err != nil {
		return uuid.Nil, fmt.Errorf("%w: reading %s: %w", ErrMalformed, field, err)
	}

	id, err := uuid.FromBytes(raw)
	if err != nil {
		return uuid.Nil, fmt.Errorf("%w: reading %s: %w", ErrMalformed, field, err)
	}

	return id, nil
}

// signedBody returns the bytes Seal signs and Open verifies: the header's
// canonical encoding, the encapsulated key and the ciphertext, each as its
// own length-prefixed field so the hub cannot shift bytes from one into
// another and produce the same signed body from different inputs.
func signedBody(headerCanonical, encapsulation, ciphertext []byte) []byte {
	return canonical.New().
		Nested(headerCanonical).
		Bytes(encapsulation).
		Bytes(ciphertext).
		Finish()
}

// Seal encrypts plaintext to recipient under h, and signs the header
// together with the encapsulation and ciphertext under senderIdentity, so
// the hub cannot change one field of any of them without Open noticing.
//
// rand is currently unused: crypto/hpke's NewSender draws the HPKE
// ephemeral KEM key pair from an internal, unexported randomness source
// (crypto/internal/rand, not crypto/rand) with no public hook to inject an
// alternate reader -- unlike crypto/ecdh.Curve.GenerateKey, which genuinely
// honors the reader passed to GenerateEncryptionKey. The parameter is kept
// because this signature is part of the module's contract. For this reason
// testdata/vectors/envelope.json is only partly reproducible.
func Seal(rand io.Reader, h Header, senderIdentity identity.PrivateKey,
	recipient EncryptionPublicKey, plaintext []byte,
) (*Envelope, error) {
	_ = rand // see the doc comment above

	return sealKind(h, senderIdentity, recipient, plaintext, mpcKind())
}

// kind is one kind of envelope: the domain its sender signature is made
// under and the HPKE info derived from its header's canonical encoding. The
// header, the HPKE suite and the AAD (the header's canonical encoding) are
// the same for every kind, so the kinds differ only where a ciphertext or a
// signature of one kind is refused as the other.
type kind struct {
	signDomain canonical.Domain
	info       func(headerCanonical []byte) []byte
}

// mpcKind is the kind Seal and Open speak: signed under
// canonical.DomainRelayEnvelope, with the header's canonical encoding as
// the HPKE info.
func mpcKind() kind {
	return kind{signDomain: canonical.DomainRelayEnvelope, info: mpcInfo}
}

// mpcInfo is the HPKE info of a round message: the header's canonical
// encoding itself.
func mpcInfo(headerCanonical []byte) []byte {
	return headerCanonical
}

// sealKind is Seal for any kind: it sets the header layout and signer protocol,
// encrypts plaintext to recipient with the kind's HPKE info and the header
// as AAD, and signs the header, encapsulation and ciphertext under the
// kind's signature domain.
func sealKind(h Header, senderIdentity identity.PrivateKey, recipient EncryptionPublicKey, plaintext []byte,
	envelopeKind kind,
) (*Envelope, error) {
	if len(plaintext) > MaxPlaintextSize {
		return nil, fmt.Errorf(
			"%w: plaintext is %d bytes, exceeds the %d byte MaxPlaintextSize",
			ErrMalformed,
			len(plaintext),
			MaxPlaintextSize,
		)
	}

	h.Version = HeaderVersion
	h.ProtocolVersion = protocol.SignerProtocolV2

	recipientKey, err := ecdh.X25519().NewPublicKey(recipient)
	if err != nil {
		return nil, fmt.Errorf("%w: parsing recipient encryption key: %w", ErrMalformed, err)
	}

	hpkeRecipient, err := hpke.NewDHKEMPublicKey(recipientKey)
	if err != nil {
		return nil, fmt.Errorf("%w: constructing HPKE recipient key: %w", ErrMalformed, err)
	}

	headerCanonical := h.Canonical()

	encapsulation, sender, err := hpke.NewSender(
		hpkeRecipient, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), envelopeKind.info(headerCanonical))
	if err != nil {
		return nil, fmt.Errorf("%w: setting up HPKE sender: %w", ErrBackend, err)
	}

	ciphertext, err := sender.Seal(headerCanonical, plaintext)
	if err != nil {
		return nil, fmt.Errorf("%w: encrypting envelope payload: %w", ErrBackend, err)
	}

	signature, err := identity.Sign(senderIdentity, envelopeKind.signDomain,
		signedBody(headerCanonical, encapsulation, ciphertext))
	if err != nil {
		return nil, fmt.Errorf("%w: signing envelope: %w", ErrMalformed, err)
	}

	return &Envelope{
		Header:          h,
		Encapsulation:   encapsulation,
		Ciphertext:      ciphertext,
		SenderSignature: signature,
	}, nil
}

// Open verifies the sender's signature over the header, encapsulation and
// ciphertext before attempting HPKE decryption. Decryption errors do not expose
// the ciphertext or its length. A nil env is refused with ErrMalformed.
//
// Callers must enforce expiration and replay protection using ExpiresAtUnixMs
// and MessageID; this package checks their structure, not their runtime state.
func Open(env *Envelope, senderIdentity identity.PublicKey, recipientKey EncryptionPrivateKey) ([]byte, error) {
	return openKind(env, senderIdentity, recipientKey, mpcKind())
}

// openKind is Open for any kind: it refuses a nil envelope and an unsupported
// header, verifies the sender signature under the kind's domain, and only
// then decrypts with the kind's HPKE info and the header as AAD. Every
// decryption failure is the same ErrDecryptionFailed, with no detail.
func openKind(env *Envelope, senderIdentity identity.PublicKey, recipientKey EncryptionPrivateKey,
	envelopeKind kind,
) ([]byte, error) {
	if env == nil {
		return nil, fmt.Errorf("%w: no envelope", ErrMalformed)
	}

	if env.Header.Version != HeaderVersion || !protocol.SupportsSignerProtocol(env.Header.ProtocolVersion) {
		return nil, fmt.Errorf(
			"%w: envelope header layout %d protocol %d is unsupported", ErrUnsupportedVersion,
			env.Header.Version, env.Header.ProtocolVersion)
	}

	headerCanonical := env.Header.Canonical()

	err := identity.Verify(senderIdentity, envelopeKind.signDomain,
		signedBody(headerCanonical, env.Encapsulation, env.Ciphertext), env.SenderSignature)
	if err != nil {
		return nil, fmt.Errorf("%w: verifying envelope signature: %w", ErrSignatureInvalid, err)
	}

	priv, err := ecdh.X25519().NewPrivateKey(recipientKey)
	if err != nil {
		return nil, fmt.Errorf("%w: parsing recipient encryption key: %w", ErrMalformed, err)
	}

	hpkeRecipient, err := hpke.NewDHKEMPrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("%w: constructing HPKE recipient key: %w", ErrMalformed, err)
	}

	recipient, err := hpke.NewRecipient(
		env.Encapsulation,
		hpkeRecipient,
		hpke.HKDFSHA256(),
		hpke.ChaCha20Poly1305(),
		envelopeKind.info(headerCanonical),
	)
	if err != nil {
		return nil, fmt.Errorf("%w: setting up HPKE recipient", ErrDecryptionFailed)
	}

	plaintext, err := recipient.Open(headerCanonical, env.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("%w: decrypting envelope payload", ErrDecryptionFailed)
	}

	return plaintext, nil
}
