package transfer

import (
	"errors"
	"time"

	"github.com/gokern/null"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/envelope"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
)

// The bounds on what a hub sends in a transfer, checked before anything is
// decoded: the canonical bytes of one restore part, and the parts one bundle
// carries (one per issuing seat).
const (
	MaxRestorePartCanonicalBytes = 8192
	MaxBundleParts               = 4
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

// ErrShareAttested reports that the account holds a restored share an
// acceptance the node signed attests: a later restore never replaces it.
// Nothing was stored.
var ErrShareAttested = errors.New("the account holds a restored share an acceptance attests")

// ErrPartUnopened reports that a restore part sealed to the node did not
// open: it is not sealed to the node, not sealed by the issuer it names, or
// not a restore part at all. It carries no detail, so nothing another party
// put into a part reaches an error.
var ErrPartUnopened = errors.New("a restore part did not open for this signer")

// CopyHash is the hash that names a share backup by its canonical bytes, as
// artifacts.ShareBackup.Hash names a decoded one. The node computes it over
// the bytes it was handed, so it names a copy whether or not the copy
// decodes.
func CopyHash(canonicalBytes []byte) string {
	return canonical.HashString(canonical.DomainShareBackupHash, canonicalBytes)
}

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
// Part, Attestation, KeyAttestation, Acceptance and Refusal is set; Backup
// is set only beside a Part, and Mark only beside a Refusal.
// With all of them nil the frame gets no answer, and Silent names why for
// the log (empty for an answer that needs none, such as an admitted try).
type Outcome struct {
	Part        *Signed
	Backup      *Signed
	Attestation *Signed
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
// and the end of the manifest's window, at which it is deleted. Attestation
// is the restore attestation the node signed for it, when it signed one;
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
	Attestation         *Signed
	KeyAttestation      *Signed
}

// Answer is the node's stored answer to a request for one seat of a try: the
// signed restore part made from the copy with BackupHash, or the signed
// refusal, with Refusal naming why.
type Answer struct {
	AccountID  ids.AccountID
	KeyEpoch   uint64
	Seat       string
	AttemptID  ids.AttemptID
	BackupHash string
	Refusal    string
	Part       Signed
	StoredAt   time.Time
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

// RestoredShare is a seat's share the node restored as its new holder,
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
// whatever key epoch it was sealed under, or the share restored in the try
// itself. A share attested once is never replaced, so a later try of its
// seat takes it instead of restoring another.
func (s RestoredShare) Serves(try Try) bool {
	if s.AccountID != try.AccountID || s.Seat != try.OwnSeat {
		return false
	}

	attemptID, attached := s.AttemptID.Get()

	return !attached || (attemptID == try.AttemptID && s.KeyEpoch == try.KeyEpoch)
}

// StoredCopy is a backup copy the node holds, with the round and version it
// was made under and the key set it was encrypted to.
type StoredCopy struct {
	Copy       Signed
	RoundID    ids.RoundID
	VaultID    ids.VaultID
	VaultHash  string
	KeySetHash string
	Keys       []KeyEntry
}

// KeyEntry is one seat's entry of a stored copy's key set: the signer whose
// recovery key the copy was encrypted to, and that key's issue.
type KeyEntry struct {
	Seat     string
	SignerID ids.SignerID
	Issue    uint64
}

// RestoreSeal is what a restore part is sealed to: the version naming its
// recipient, the recipient's encryption key, the suite, and the end of the
// part's validity.
type RestoreSeal struct {
	Version         artifacts.VaultManifest
	Recipient       envelope.EncryptionPublicKey
	Suite           protocol.Suite
	ExpiresAtUnixMs int64
}
