package transfer

import (
	"errors"
	"time"

	"github.com/gokern/null"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
)

// ErrTryGone reports that the try a unit came to store under was deleted
// meanwhile: it was replaced, aborted or swept at the end of its window.
// Nothing was stored.
var ErrTryGone = errors.New("the transfer try is no longer stored")

// ErrAttemptReused reports an attempt id the node already stores for another
// account. An attempt id names one try, so this is never a repeat; an
// account's own stored try under the attempt is replaced before the insert
// instead. Nothing was stored.
var ErrAttemptReused = errors.New("the attempt id names another transfer try")

// Signed is one signed canonical artifact: the canonical bytes and the
// identity signature standing over them.
type Signed struct {
	Canonical         []byte
	IdentitySignature []byte
}

// Refusal is a refusal answered with an error frame naming the attempt:
// ATTEMPT_EXPIRED when Expired, STALE_ATTEMPT otherwise. Reason is the node's
// own word for it.
type Refusal struct {
	Expired bool
	Reason  Reason
}

// Outcome is what the node answers a transfer frame with. At most one of
// KeyAttestation, Acceptance and Refusal is set, and Mark only beside a
// Refusal.
// With all of them nil the frame gets no answer, and Silent names why for
// the log (empty for an answer that needs none, such as an admitted try).
type Outcome struct {
	// KeyAttestation is the key attestation the node answers a manifest with.
	KeyAttestation *Signed
	Refusal        *Refusal
	// Mark is the node's stored acceptance of the account, as answered,
	// beside a refusal of a manifest's key epoch: the hub learns from it the
	// floor the node judged the key epoch against. Nil for any other answer
	// and when the node accepted nothing of the account.
	Mark []byte
	// Acceptance is the node's encoded signed acceptance of a successor's
	// draft, as stored and answered.
	Acceptance []byte
	Silent     Reason
}

// Try is a transfer of one account's key at one key epoch that the node
// admitted: the attempt and manifest it was admitted with, the target
// version, the base certificate it starts from, the node's role and own seat,
// and the end of the manifest's window, at which it is deleted.
// KeyAttestation is the key attestation, nil until the node signed it.
type Try struct {
	AccountID           ids.AccountID
	KeyEpoch            uint64
	VaultID             ids.VaultID
	AttemptID           ids.AttemptID
	Manifest            []byte
	ManifestHash        string
	TargetHash          string
	BaseCertificateHash string
	BaseKeyEpoch        uint64
	Role                Role
	OwnSeat             string
	ExpiresAt           time.Time
	AdmittedAt          time.Time
	KeyAttestation      *Signed
}

// History is a final certificate of an account the node verified on its own
// chain, whether or not it holds the account, kept as the base a later
// transfer of an account it holds no state of starts from.
type History struct {
	AccountID       ids.AccountID
	KeyEpoch        uint64
	VaultID         ids.VaultID
	VaultHash       string
	CertificateHash string
	File            []byte
	StoredAt        time.Time
}

// HistoryState is where one history row of an account stands: its key
// epoch, the version it was final in and the hash of its certificate.
type HistoryState struct {
	KeyEpoch        uint64
	VaultID         ids.VaultID
	VaultHash       string
	CertificateHash string
}

// RestoredShare is a seat's share the node holds as its new holder,
// sealed, with the suite and backend version it is sealed under and its own
// public share. While AttemptID is set it belongs to the try with that
// attempt and goes with it; without one an acceptance the node signed
// attests it, and it outlives every try of the account. KeyEpoch is the key
// epoch it was sealed under either way.
type RestoredShare struct {
	AccountID      ids.AccountID
	KeyEpoch       uint64
	AttemptID      null.Null[ids.AttemptID]
	Seat           string
	Suite          string
	BackendVersion string
	Sealed         secret.Sealed
	OwnPublicShare []byte
	StoredAt       time.Time
}

// Attested reports whether an acceptance the node signed attests the share,
// which then belongs to no try.
func (s RestoredShare) Attested() bool {
	return !s.AttemptID.Valid
}

// Serves reports whether the share is the one try signs with on its seat:
// a share of the try's account and seat that an acceptance attests,
// whatever key epoch it was sealed under, or the share held for the try
// itself. A share attested once is never replaced, so a later try of its
// seat takes it.
func (s RestoredShare) Serves(try Try) bool {
	if s.AccountID != try.AccountID || s.Seat != try.OwnSeat {
		return false
	}

	attemptID, attached := s.AttemptID.Get()

	return !attached || (attemptID == try.AttemptID && s.KeyEpoch == try.KeyEpoch)
}
