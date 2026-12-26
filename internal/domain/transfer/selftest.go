package transfer

import (
	"errors"
	"slices"
	"time"

	"github.com/vilna-io/vks-core/accessrule"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// MaxSelfTestLifetime caps how long a self-test of a try stays open after the
// node adopted it, however late the hub's deadline is. It must stay above the
// lifetime of the attempt the hub waits for, so a self-test the hub still
// waits for is never ended early by the node.
const MaxSelfTestLifetime = 10 * time.Minute

// SelfTestTryBudget is how many tries of one account and key epoch the node
// runs self-tests for within one count's life, for each quorum it may run.
const SelfTestTryBudget = 8

// SelfTestOperations is how many operations on one account and key epoch may
// fail at the self-test within the count's life.
const SelfTestOperations = 4

// SelfTestCountLifetime is how long the count of the self-tests of one
// account and key epoch lasts from its first self-test: the longest window a
// transfer manifest may have (artifact.TransferMaxWindowMs, which a test
// holds it equal to). The count's life is the node's own, whatever
// window the hub gave the try that took it, so a hub that opens tries with
// short windows cannot end a count early and start a fresh one: SelfTestCap
// holds per account and key epoch for this long. A manifest may be created
// up to artifact.TransferMaxFutureSkewMs ahead of the node's clock, so a
// try's window can outlast the count taken at its admission by at most that
// much; a self-test in that tail starts a new count. A count is never
// extended; past its end it counts as none, and the expiry sweep deletes it.
const SelfTestCountLifetime = 30 * 24 * time.Hour

// SelfTestCountEnd is the end of a count of self-tests first taken at
// taken.
func SelfTestCountEnd(taken time.Time) time.Time {
	return taken.Add(SelfTestCountLifetime)
}

// ErrQuorumUsed reports that the try already holds a self-test for the
// quorum under another attempt: a try runs each quorum once. Nothing was
// stored.
var ErrQuorumUsed = errors.New("the transfer try already holds a self-test for the quorum")

// ErrSelfTestBusy reports that another self-test of the try is pending or
// running: a try runs one at a time. Nothing was stored.
var ErrSelfTestBusy = errors.New("another self-test of the transfer try is live")

// SelfTest is the self-test of a transfer try for one quorum, as the node
// adopted it: the attempt, the try it belongs to, the sorted quorum and the
// request with its hash. ParentExpiresAt caps every deadline of the attempt.
// Its lifecycle is read as an account.Attempt by the store.
type SelfTest struct {
	AttemptID       ids.AttemptID
	AccountID       ids.AccountID
	KeyEpoch        uint64
	TryAttemptID    ids.AttemptID
	Quorum          []ids.SignerID
	RequestBytes    []byte
	RequestHash     string
	ExpiresAt       time.Time
	ParentExpiresAt time.Time
	CreatedAt       time.Time
}

// QuorumOf judges the set of signers a hub names for a self-test. It returns
// the set sorted by id bytes, and true only when the set equals one of the
// rule's minimal quorums and contains self: the node runs no other.
func QuorumOf(rule accessrule.Rule, quorum []ids.SignerID, self ids.SignerID) ([]ids.SignerID, bool) {
	if !slices.Contains(quorum, self) {
		return nil, false
	}

	sorted := slices.SortedFunc(slices.Values(quorum), ids.SignerID.Compare)

	minimal, err := rule.MinimalQuorums()
	if err != nil {
		return nil, false
	}

	for _, candidate := range minimal {
		if slices.EqualFunc(candidate, sorted, func(a accessrule.SignerID, b ids.SignerID) bool {
			return a == b.UUID()
		}) {
			return sorted, true
		}
	}

	return nil, false
}

// SelfTestCap is the most self-tests the node runs for one account and key
// epoch within a count's life: the rule's minimal quorums that contain self,
// each for SelfTestTryBudget tries and SelfTestOperations operations. A rule
// MinimalQuorums refuses is refused.
func SelfTestCap(rule accessrule.Rule, self ids.SignerID) (int, error) {
	minimal, err := rule.MinimalQuorums()
	if err != nil {
		return 0, err //nolint:wrapcheck // the rule's own refusal, classified by errors.Is
	}

	own := 0

	for _, quorum := range minimal {
		if slices.Contains(quorum, self.UUID()) {
			own++
		}
	}

	return own * SelfTestTryBudget * SelfTestOperations, nil
}
