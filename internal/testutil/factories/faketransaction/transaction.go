package faketransaction

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"math/big"
	"strconv"
	"time"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain/evm"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
)

// Keep the displayed CAIP-2 label and payload's numeric chain identifier as
// one pair so factory intents cannot describe a different signing network.
const (
	sepoliaCAIP2   = "eip155:11155111"
	sepoliaChainID = uint64(11155111)
)

// intentTTL is the window every factory intent carries: valid now, judged
// against wall-clock time by every consumer.
const intentTTL = time.Hour

const (
	// nativeTransferGasLimit is the canonical gas figure of a plain EVM
	// native transfer, the action every factory intent carries.
	nativeTransferGasLimit = 21_000
	// gweiScaleUpperBound keeps the random amount transfer-shaped: a whole
	// number of gwei-scale wei under a million gwei.
	gweiScaleUpperBound = 999_999
	// gweiInWei is the wei figure of one gwei.
	gweiInWei = 1_000_000_000_000
)

// Transaction builds one pending-decision EVM transfer row over a fresh,
// validated intent: the projections (kind, chain, hashes, window) come from
// the very intent whose canonical bytes the row stores, never invented twice.
func Transaction() *transactiondomain.Transaction {
	intent := Intent()

	now := time.Now()

	return &transactiondomain.Transaction{
		IntentID:    ids.IntentID(intent.IntentID),
		AccountID:   ids.AccountID(intent.AccountID),
		KeyEpoch:    int64(intent.KeyEpoch),
		Kind:        intent.Kind,
		ChainGID:    intent.ChainGID,
		State:       transactiondomain.StatePendingDecision,
		IntentBytes: intent.Canonical(),
		IntentHash:  intent.Hash(),
		// A pending decision carries no view, no decision artifact, no
		// signing attempt and no result yet -- the zero values below are the
		// state, spelled out rather than implied.
		View: transactiondomain.StoredView{
			Kind:    intent.Kind,
			Form:    "",
			Digests: nil,
			Body:    nil,
		},
		Decision:         nil,
		SigningAttemptID: ids.AttemptID{},
		Result:           nil,
		FailureCode:      null.Null[string]{},
		FailureDetail:    null.Null[string]{},
		ReceivedAt:       now,
		ExpiresAt:        time.UnixMilli(intent.ExpiresAtUnixMs).UTC(),
		CreatedAt:        now,
		UpdatedAt:        now,
	}
}

// Intent builds one valid, self-consistent TransactionIntent: a fresh id over
// a fresh account, Sepolia, and a payload the EVM family encoded itself.
func Intent() *artifacts.TransactionIntent {
	intentID := uuid.Must(uuid.NewV7())
	accountID := uuid.Must(uuid.NewV7())

	createdAt := time.Now()

	intent := &artifacts.TransactionIntent{
		Version:             artifacts.IntentVersion,
		IntentID:            intentID,
		AccountID:           accountID,
		AccountManifestHash: shapeHash(accountID),
		KeyEpoch:            0,
		ChainGID:            sepoliaCAIP2,
		Kind:                evm.ActionTransfer.Kind(),
		Payload:             intentPayload(),
		CreatedAtUnixMs:     createdAt.UnixMilli(),
		ExpiresAtUnixMs:     createdAt.Add(intentTTL).UnixMilli(),
	}

	validateErr := intent.Validate()
	if validateErr != nil {
		panic(validateErr)
	}

	return intent
}

// intentPayload encodes a transfer on the Sepolia network named by the
// intent's ChainGID.
func intentPayload() []byte {
	payload, err := evm.EncodeIntent(evm.TxIntent{
		ChainID: sepoliaChainID,
		Action:  evm.ActionTransfer,
		Payment: evm.Payment{
			Self: &evm.SelfPayment{
				Nonce: 0, GasLimit: nativeTransferGasLimit,
				MaxFeePerGas: "30000000000", MaxPriorityFeePerGas: "1000000000",
			},
			// A self-paid transfer carries no sponsor's envelope.
			Sponsored: nil,
		},
		To:    recipient(),
		Value: amount(),
		// A plain native transfer carries none of the other actions' fields.
		Token:        "",
		Spender:      "",
		Amount:       "",
		AccountNonce: 0,
		Ingredient:   nil,
		Data:         nil,
	})
	if err != nil {
		panic(err)
	}

	return payload
}

// recipient renders a fresh random EVM address: a fresh uuid v7 is hashed to
// the sixty-four hex digits the address shape the family's own validation
// demands is cut from, the same derive-hex-from-a-fresh-uuid style the
// sibling factories use for their stand-in fingerprints. A value, never a
// structure -- every intent carries one recipient; which one is
// nobody's decision.
func recipient() string {
	fresh := uuid.Must(uuid.NewV7())

	digest := sha256.Sum256(fresh[:])

	return "0x" + hex.EncodeToString(digest[:])[:40]
}

// amount renders a transfer-shaped wei figure at a random gwei scale: a whole
// number of gwei between 1 and the upper bound, over crypto/rand. The figure
// is a value, not a structure; it carries no uniqueness burden -- the
// intent id is the row's natural key -- it only keeps a failing diff
// readable.
func amount() string {
	// rand.Int answers [0, bound), so the +1 keeps the floor at one gwei.
	scale, err := rand.Int(rand.Reader, big.NewInt(gweiScaleUpperBound))
	if err != nil {
		panic(err)
	}

	return strconv.FormatUint((scale.Uint64()+1)*gweiInWei, 10)
}

// shapeHash derives the well-formed account-manifest-hash stand-in from the
// account's own id, so two intents never share one: the artifact's validation
// checks the sha256 spelling, and nothing here can promise a real manifest
// answers it.
func shapeHash(id uuid.UUID) string {
	digest := sha256.Sum256(id[:])

	return "sha256:" + hex.EncodeToString(digest[:])
}
