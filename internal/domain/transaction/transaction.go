package transaction

import (
	"bytes"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gokern/null"
	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// State is a transaction's lifecycle and matches transactions_state_check.
//
// ENUM(pending_decision, approved, rejected, signing, participation_completed, signed, failed, expired)
//
//go:generate go tool go-enum --values
type State string

// Decision is a manager's verdict on a transaction; the values are lowercase
// and match transactions_decision_check in the baseline migration.
//
// ENUM(approved, rejected)
type Decision string

// DecisionSource names who decided. Only the manager decides:
// every decision on a vault or a transaction is an explicit
// manager action, never an automatic one.
type DecisionSource string

const DecisionSourceManager DecisionSource = "manager"

// DecisionSources lists every declared DecisionSource; enum_check_test.go's
// TestEnumCheckConstraints consumes it to pin
// transactions_decision_source_check in both directions.
func DecisionSources() []DecisionSource {
	return []DecisionSource{DecisionSourceManager}
}

// ProposedDecision is what a manager hands the decide path: the verdict and
// the axes of the intent it is over, so the stored row can be matched against
// the row the manager believed they were deciding on.
type ProposedDecision struct {
	IntentID   ids.IntentID
	AccountID  ids.AccountID
	KeyEpoch   int64
	IntentHash string
	Decision   Decision
	DecidedAt  time.Time
}

// StoredDecision is the decision as this signer stores it: the verdict, who
// took it, and the signed artifact with its hash, byte for byte.
type StoredDecision struct {
	Decision      Decision
	Source        DecisionSource
	ArtifactBytes []byte
	ArtifactHash  string
	DecidedAt     time.Time
}

// StoredResult is the terminal signing result: the raw bytes the signature
// produced, the identifier they are known by, the payload bytes that were
// signed, byte for byte, and the form those raw bytes take.
//
// Form is the family's own statement about what RawTransaction IS, carried
// from chain.Assembled.Form through the attempt: a broadcast-ready
// transaction, or an ingredient a sponsor's envelope will later consume.
// It is stored rather than re-derived from
// the announcement's view because the two are answers to different
// questions — what the family said it would build, and what it built — and a
// reader that recomputed the second from the first would be quoting the
// first.
//
// RawTransaction and TransactionHash keep their names across both forms: the
// artifact's own fields are named that way (artifacts.TransactionResult), and
// renaming them here would leave the row and the signed artifact disagreeing
// about which field is which. For an ingredient the hash is the action's own
// EIP-712 digest rather than a transaction hash, which is exactly what Form
// is there to say.
type StoredResult struct {
	RawTransaction  []byte
	TransactionHash string
	PayloadBytes    []byte
	PayloadHash     string
	Form            chain.Form
}

// StoredView is the chain family's own typed view of an intent, as this
// signer computed it at announcement time and stores it.
//
// Kind and Form are the family's statements about what it viewed and what
// signing it will eventually produce; Digests are the plan's messages in plan
// order -- the only values every signer in a quorum is required to compute
// identically, which is why the manager is shown them. Body is the family's
// own JSON object in the signer contract's shape, carried as opaque bytes for
// the same reason chain.Intent carries Payload: the encoding belongs to the
// family's package, and nothing between it and the transport encoder reopens
// it.
type StoredView struct {
	Kind    protocol.IntentKind
	Form    chain.Form
	Digests [][]byte
	Body    []byte
}

// Clone returns a deep copy of the view, so a caller that mutates the digests
// or the body it was handed cannot reach the row the copy came from.
func (v StoredView) Clone() StoredView {
	result := v
	result.Body = bytes.Clone(v.Body)

	if v.Digests != nil {
		result.Digests = make([][]byte, len(v.Digests))
		for index, digest := range v.Digests {
			result.Digests[index] = bytes.Clone(digest)
		}
	}

	return result
}

// MaxKindLength bounds stored intent kinds in bytes, matching PostgreSQL's
// octet_length constraint. Ingress must apply the same bound so a terminal
// refusal can be persisted instead of becoming a retryable storage error.
const MaxKindLength = 64

// CheckKind rejects values the transactions.kind column cannot store: excessive
// byte length, NUL and invalid UTF-8. PostgreSQL rejects invalid text before its
// CHECK constraints, so these defects must be refused before insertion.
// Empty kinds are rejected earlier by TransactionIntent.Validate.
func CheckKind(kind protocol.IntentKind) error {
	if !utf8.ValidString(string(kind)) {
		return werr.Wrapf(ErrUnstorableKind, "it is not valid UTF-8")
	}

	// Only U+0000 encodes to a 0x00 byte in UTF-8, so after the check above
	// this is the byte-level rule as well as the rune-level one.
	if strings.ContainsRune(string(kind), 0) {
		return werr.Wrapf(ErrUnstorableKind, "it carries a NUL")
	}

	if len(kind) > MaxKindLength {
		return werr.Wrapf(
			ErrUnstorableKind,
			"it is %d bytes, past the %d this signer stores",
			len(kind),
			MaxKindLength,
		)
	}

	return nil
}

// Transaction is one transaction intent this signer received, on the
// (account, key epoch) axis the signing attempt runs over. Kind and ChainGID
// are the intent's own wire identity (artifacts.TransactionIntent); the
// family is read off ChainGID's CAIP-2 namespace rather than stored, because
// an intent cannot name one family and a chain id belonging to another.
// View is the chain seam's own typed rendering of the payload for the
// manager: the family computes it at announcement time, and nothing between
// storage and the manager's surface reopens the JSON it carries.
type Transaction struct {
	IntentID         ids.IntentID
	AccountID        ids.AccountID
	KeyEpoch         int64
	Kind             protocol.IntentKind
	ChainGID         string
	State            State
	IntentBytes      []byte
	IntentHash       string
	View             StoredView
	Decision         *StoredDecision
	SigningAttemptID ids.AttemptID
	Result           *StoredResult
	FailureCode      null.Null[string]
	FailureDetail    null.Null[string]
	ReceivedAt       time.Time
	ExpiresAt        time.Time
	CreatedAt        time.Time
	UpdatedAt        time.Time
}

// Params is what a received intent is stored from: the identity and axes the
// announcement names, the canonical bytes and digest it was received as, and
// the window it may be decided in.
type Params struct {
	IntentID    ids.IntentID
	AccountID   ids.AccountID
	KeyEpoch    int64
	Kind        protocol.IntentKind
	ChainGID    string
	IntentBytes []byte
	IntentHash  string
	ExpiresAt   time.Time
}

// NewTransaction stores a received intent as pending a decision. The row has
// no view, decision, result or failure yet: the chain family computes the
// view when the announcement is taken, and the manager's verdict and the
// signature come later through the commands. The window must close after the
// instant the intent was received, because the row would otherwise claim it
// expires before it arrived; the digest and bytes are held to the shape the
// transactions table enforces. The announcement door checks the kind (see
// CheckKind) because the database answers an unstorable one with an input
// error, so it is not repeated here.
func NewTransaction(params Params, now time.Time) (*Transaction, error) {
	switch {
	case !params.ExpiresAt.After(now):
		return nil, werr.Wrapf(ErrInvalidTransaction, "the window closes at %s, not after %s", params.ExpiresAt, now)
	case params.KeyEpoch < 0:
		return nil, werr.Wrapf(ErrInvalidTransaction, "key epoch %d is negative", params.KeyEpoch)
	case len(params.IntentBytes) == 0:
		return nil, werr.Wrapf(ErrInvalidTransaction, "the intent carries no bytes")
	case !wellFormedHash(params.IntentHash):
		return nil, werr.Wrapf(ErrInvalidTransaction, "the intent digest is not a prefixed sha256 digest")
	}

	return &Transaction{
		IntentID:         params.IntentID,
		AccountID:        params.AccountID,
		KeyEpoch:         params.KeyEpoch,
		Kind:             params.Kind,
		ChainGID:         params.ChainGID,
		State:            StatePendingDecision,
		IntentBytes:      params.IntentBytes,
		IntentHash:       params.IntentHash,
		View:             StoredView{Kind: "", Form: "", Digests: nil, Body: nil},
		Decision:         nil,
		SigningAttemptID: ids.AttemptID{},
		Result:           nil,
		FailureCode:      null.Null[string]{},
		FailureDetail:    null.Null[string]{},
		ReceivedAt:       now,
		ExpiresAt:        params.ExpiresAt,
		CreatedAt:        now,
		UpdatedAt:        now,
	}, nil
}

// wellFormedHash reports whether a stored digest has the shape the digest
// columns enforce: the sha256 prefix and 64 hexadecimal characters.
func wellFormedHash(digest string) bool {
	return len(digest) == len(hashPrefix)+sha256HexLength && strings.HasPrefix(digest, hashPrefix)
}

const (
	hashPrefix      = "sha256:"
	sha256HexLength = 64
)

// Clone returns a deep copy, safe to hand to a path that mutates the
// decision, result or failure fields without exposing the caller's copy to
// the change.
func (t *Transaction) Clone() *Transaction {
	if t == nil {
		return nil
	}
	result := *t
	result.IntentBytes = bytes.Clone(t.IntentBytes)
	result.View = t.View.Clone()
	if t.Decision != nil {
		decision := *t.Decision
		decision.ArtifactBytes = bytes.Clone(t.Decision.ArtifactBytes)
		result.Decision = &decision
	}
	if t.Result != nil {
		storedResult := *t.Result
		storedResult.RawTransaction = bytes.Clone(t.Result.RawTransaction)
		storedResult.PayloadBytes = bytes.Clone(t.Result.PayloadBytes)
		result.Result = &storedResult
	}

	return &result
}

// SameImmutableInput reports whether two transaction rows are two readings of
// one intent rather than a conflicting reuse of its identifier: same id, same
// account and key epoch axes, same intent hash and byte-identical intent
// bytes.
func (t *Transaction) SameImmutableInput(other *Transaction) bool {
	if t == nil || other == nil {
		return false
	}

	return t.IntentHash == other.IntentHash && t.IntentID == other.IntentID && t.AccountID == other.AccountID &&
		t.KeyEpoch == other.KeyEpoch && bytes.Equal(t.IntentBytes, other.IntentBytes)
}
