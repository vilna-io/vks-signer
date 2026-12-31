package view

import (
	"bytes"
	"encoding/hex"
	"time"

	"github.com/gokern/null"
	"github.com/google/uuid"

	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
)

// TransactionView is one incoming transaction intent as a manager sees it. The
// signer exposes no opaque payload and no network parameters: the family's
// typed view IS the intent as the manager reads it, the digests are what
// every signer in a quorum must compute identically, the intent hash is what
// an auditor compares against the hub's view, and the canonical intent bytes
// are storage the projection never reopens.
type TransactionView struct {
	TransactionID uuid.UUID
	AccountID     uuid.UUID
	Kind          string
	ChainGID      string
	View          TransactionBodyView
	// ResultForm is what the signature produces, or produced: the family's
	// announcement-time statement until a result exists, and the form of the
	// bytes it actually assembled afterwards. The two agree for every intent
	// the family builds normally; they are separate fields on the row because
	// only one of them is a fact.
	ResultForm string
	Digests    []string
	IntentHash string
	State      string
	// Decision, DecisionSource, DecisionArtifactHash and DecidedAt are empty
	// until a decision exists. The empty value is outside each field's
	// domain (a decision and its source are enumerated members, the artifact
	// hash is a fixed-format digest, and an instant of zero is no decision
	// time), so empty means "no decision yet" and the encoder omits them.
	Decision             string
	DecisionSource       string
	DecisionArtifactHash string
	SigningAttemptID     null.Null[uuid.UUID]
	// TransactionHash and ResultPayloadHash are empty until a result exists,
	// for the same reason: a hash is never the empty string.
	TransactionHash   string
	ResultPayloadHash string
	FailureCode       null.Null[string]
	FailureDetail     null.Null[string]
	ReceivedAt        time.Time
	ExpiresAt         time.Time
	DecidedAt         time.Time
	CreatedAt         time.Time
	UpdatedAt         time.Time
}

// TransactionBodyView is the chain family's own typed view of an intent, exactly as the
// family rendered it at announcement time.
//
// Body is carried unread. It is a JSON object in the shape the signer
// contract declares for the family — its own "family" discriminator included
// — and the transport encoder is what decodes it into the generated union.
// Reopening it here would put a second reader of the family's grammar in a
// layer that exists to project rows, and a projection may not fail.
type TransactionBodyView struct {
	Body []byte
}

// Absent reports that no family ever computed this view.
//
// It is true for exactly one kind of row, and the contract says so in as many
// words: an intent refused at ingress. The announce path inserts such a row
// before the family is asked at all, so it ends
// up `failed` under transaction.ReasonIntentInvalid with the zero StoredView — and the storage
// adapter normalises the JSON null it wrote back to that same emptiness, so
// there is one spelling to test.
//
// The predicate is the stored view's OWN emptiness rather than the state and
// failure-code pair, and deliberately: those two are a description of how the
// row got that way, and a reader that re-derived the condition from them would
// go wrong the first time any other path stored a row with no view.
func (v TransactionBodyView) Absent() bool { return len(v.Body) == 0 }

// ToTransactionView projects a stored transaction intent. An undecided
// transaction has no decision fields at all rather than empty ones a client
// would have to tell apart from a decision of "".
func ToTransactionView(value *transactiondomain.Transaction) TransactionView {
	projection := TransactionView{
		TransactionID:        value.IntentID.UUID(),
		AccountID:            value.AccountID.UUID(),
		Kind:                 string(value.Kind),
		ChainGID:             value.ChainGID,
		View:                 TransactionBodyView{Body: bytes.Clone(value.View.Body)},
		ResultForm:           string(value.View.Form),
		Digests:              digests(value.View.Digests),
		IntentHash:           value.IntentHash,
		State:                string(value.State),
		Decision:             "",
		DecisionSource:       "",
		DecisionArtifactHash: "",
		SigningAttemptID:     null.Null[uuid.UUID]{},
		TransactionHash:      "",
		ResultPayloadHash:    "",
		FailureCode:          value.FailureCode,
		FailureDetail:        value.FailureDetail,
		ReceivedAt:           value.ReceivedAt,
		ExpiresAt:            value.ExpiresAt,
		DecidedAt:            time.Time{},
		CreatedAt:            value.CreatedAt,
		UpdatedAt:            value.UpdatedAt,
	}

	if value.Decision != nil {
		projection.Decision = string(value.Decision.Decision)
		projection.DecisionSource = string(value.Decision.Source)
		projection.DecisionArtifactHash = value.Decision.ArtifactHash
		projection.DecidedAt = value.Decision.DecidedAt
	}

	if !value.SigningAttemptID.IsZero() {
		attemptID := value.SigningAttemptID.UUID()
		projection.SigningAttemptID = null.From(attemptID)
	}

	if value.Result != nil {
		projection.TransactionHash = value.Result.TransactionHash
		projection.ResultPayloadHash = value.Result.PayloadHash
		// The form the family actually produced replaces the form it said it
		// would produce. Before a result exists the view's own answer is the
		// only one there is; once one exists it is the weaker of the two, and
		// showing it would leave a manager reading a prediction beside the
		// bytes that settled it.
		projection.ResultForm = string(value.Result.Form)
	}

	return projection
}

// ToTransactionViews projects a page of intents in storage order.
func ToTransactionViews(values []*transactiondomain.Transaction) []TransactionView {
	projections := make([]TransactionView, len(values))
	for index, value := range values {
		projections[index] = ToTransactionView(value)
	}

	return projections
}

// digests renders the signing plan's messages the way the contract publishes
// them: "0x" and lower-case hex, one entry per request, in plan order. They
// are the only values every signer in a quorum is required to compute
// identically, which is why they are shown at all — an operator compares them
// across signers by eye.
func digests(values [][]byte) []string {
	if len(values) == 0 {
		return nil
	}

	result := make([]string, len(values))
	for index, value := range values {
		result[index] = "0x" + hex.EncodeToString(value)
	}

	return result
}
