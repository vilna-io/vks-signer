package announcementresponder

import (
	"time"

	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
)

// The requests and results below are this worker's own vocabulary for the
// ports it declares. The application services speak their own types; the
// composition root translates between the two field by field, so neither side
// imports the other.

// Foundation is the immutable account identity a ceremony runs under: the
// manifest this signer already admitted.
type Foundation struct {
	AccountID ids.AccountID
	Manifest  artifacts.AccountManifest
}

// Adoption is one Hub-minted attempt this signer takes as its own.
type Adoption struct {
	AttemptID    ids.AttemptID
	AccountID    ids.AccountID
	KeyEpoch     int64
	Kind         account.AttemptKind
	RequestBytes []byte
	RequestHash  string
	ExpiresAt    time.Time
	// LiveDeadline reports the deadline the runtime currently holds for an
	// attempt's control. Nil means nothing is held.
	LiveDeadline pairing.Deadline
	// ParentExpiry is the immutable window the attempt runs under: the
	// vault's or the intent's. The zero time means the caller holds no window.
	ParentExpiry time.Time
}

// Outcome is one attempt's terminal success: the exact response bytes it
// produced, the material it created where it created any, and the epoch state
// it earns.
type Outcome struct {
	AttemptID  ids.AttemptID
	Response   artifact.Response
	Material   *account.Material
	EpochState account.EpochState
	AuditEvent audit.EventType
}

// CertificateAcceptance is one announced account certificate, already decoded
// and verified, that this signer is asked to accept.
type CertificateAcceptance struct {
	AccountID           ids.AccountID
	KeyEpoch            int64
	AccountManifestHash string
	CertificateBytes    []byte
	CertificateHash     string
}

// Activation is the account this signer is making active, taken from the
// complete certificate the Hub announced.
type Activation struct {
	AccountID       ids.AccountID
	KeyEpoch        int64
	CertificateHash string
	PublicKey       []byte
	Address         string
}

// ClosureOutcome is the local result of applying an AccountClosed control.
type ClosureOutcome uint8

// The outcomes a closure reports.
const (
	ClosureRetired ClosureOutcome = iota + 1
	ClosureAlreadyTerminal
	ClosureUnknown
)

// Closure reports the account row when this signer knew it and the outcome
// when it did not.
type Closure struct {
	Outcome ClosureOutcome
	Account *account.Account
}

// SigningAdoption is one Hub-minted signing attempt this signer takes as its
// own, together with the transaction it signs.
type SigningAdoption struct {
	IntentID     ids.IntentID
	AttemptID    ids.AttemptID
	RequestBytes []byte
	RequestHash  string
	ExpiresAt    time.Time
	// LiveDeadline reports the deadline the runtime currently holds for the
	// attempt the fresh identifier would replace. Nil means nothing is held.
	LiveDeadline pairing.Deadline
}

// SigningCompletion is what a finished signature commits: the immutable result
// payload the Hub is told, and the raw transaction a manager can broadcast.
type SigningCompletion struct {
	IntentID        ids.IntentID
	AttemptID       ids.AttemptID
	Result          []byte
	RawTransaction  []byte
	TransactionHash string
	// Form is what RawTransaction is, as the chain family reported it.
	Form chain.Form
}
