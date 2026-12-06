package pairing

import (
	"fmt"
	"io"
	"strconv"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// Envelope is one opaque end-to-end MPC message. The Hub stores and routes it
// without being able to read it; the routing projections beside the signed
// header exist so the Hub can validate what it stores against the header it
// must never fully decode.
//
// The ciphertext is carried here, so this type implements the redaction the
// global secret boundary requires. See its Format method.
type Envelope struct {
	HeaderCanonical []byte
	Encapsulation   []byte
	Ciphertext      []byte
	SenderSignature []byte
	ProtocolVersion protocol.SignerProtocolVersion
	MessageID       ids.MessageID
	AccountID       ids.AccountID
	// AccountManifestHash is the routing PROJECTION of the same field inside
	// the signed header, and it is carried beside the header rather than
	// derived from it because the Hub compares the two before it stores
	// anything: an envelope whose projection disagrees with what the sender
	// signed is refused, and one that omits the projection disagrees with
	// every header there is.
	AccountManifestHash []byte
	KeyEpoch            uint64
	AttemptID           ids.AttemptID
	Suite               protocol.Suite
	SenderSignerID      ids.SignerID
	RecipientSignerID   ids.SignerID
	Round               uint64
	Sequence            uint64
	IssuedAtUnixMs      int64
	ExpiresAtUnixMs     int64
}

// String renders only what is safe to record: identifiers, ordering and sizes.
// Never the ciphertext, the encapsulation or the signature.
func (e Envelope) String() string {
	return "envelope{message=" + e.MessageID.String() +
		" attempt=" + e.AttemptID.String() +
		" account=" + e.AccountID.String() +
		" sender=" + e.SenderSignerID.String() +
		" recipient=" + e.RecipientSignerID.String() +
		" round=" + strconv.FormatUint(e.Round, 10) +
		" sequence=" + strconv.FormatUint(e.Sequence, 10) +
		" ciphertext_bytes=" + strconv.Itoa(len(e.Ciphertext)) + "}"
}

// GoString redacts %#v the same way.
func (e Envelope) GoString() string { return e.String() }

// Format implements fmt.Formatter, which is what makes the redaction cover
// every verb rather than the five that consult Stringer: %d, %b, %o, %c and %U
// otherwise fall through to the reflection printer, which prints the
// ciphertext's raw bytes. pkg/secretbuf carries the long form of this
// reasoning; this type closes the same gap for the same reason.
//
// The verb is ignored on purpose: a verb-dependent rendering is exactly the
// hole this method exists to close.
func (e Envelope) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, e.String())
}

// MarshalJSON always fails: encoding/json would otherwise base64-encode the
// ciphertext with no error at all. Failing loudly turns an accidental
// json.Marshal into an error instead of a silent leak.
func (Envelope) MarshalJSON() ([]byte, error) {
	return nil, werr.Wrapf(errorz.BackendFailure, "relay envelopes must not be serialized")
}
