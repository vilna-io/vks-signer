package announcementresponder

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
)

// TrySelfTests is the node's side of the self-test of a transfer try for one
// minimal quorum. Admit judges a request against the node's own rows and
// adopts it, answering a refusal, a reason to stay silent, or the self-test
// adopted now or stored before; an error is the node's own failure, and the
// request repeated is judged again. Attempt reads the self-test under an
// attempt as an attempt of kind activation, with the cap of its deadlines;
// false when there is none. Begin, Succeed and Fail move it through its life
// as the ceremony attempts' own do; a self-test gone with its try is
// transfer.ErrTryGone to Begin and Succeed, and false to Fail.
//
// Implemented by internal/app/transferservice.SelfTests, through the
// composition root.
type TrySelfTests interface {
	Admit(ctx context.Context, req TrySelfTestRequest) (TrySelfTestAdmission, error)
	Attempt(ctx context.Context, attemptID ids.AttemptID) (*account.Attempt, time.Time, bool, error)
	Begin(ctx context.Context, attemptID ids.AttemptID) error
	Succeed(ctx context.Context, attemptID ids.AttemptID, response artifact.Response) (*account.Attempt, error)
	Fail(ctx context.Context, attemptID ids.AttemptID, state account.AttemptState, code string) (bool, error)
}

// TrySelfTestRequest is the hub's request for the self-test of a try as the
// frame carried it: the attempt, the challenge's canonical bytes, the quorum
// in the frame's order and the frame's deadline.
type TrySelfTestRequest struct {
	AttemptID      ids.AttemptID
	Challenge      []byte
	Quorum         []ids.SignerID
	DeadlineUnixMs int64
}

// TrySelfTestAdmission is what admitting a request came to. Attempt is the
// self-test adopted or stored, with ParentExpiresAt, the cap of every
// deadline of it, and Quorum, the quorum it stores, sorted by id; nil when
// the request was refused, with Refusal set, or is left unanswered, with
// Silent naming why.
type TrySelfTestAdmission struct {
	Attempt         *account.Attempt
	ParentExpiresAt time.Time
	Quorum          []ids.SignerID
	Refusal         *transfer.Refusal
	Silent          transfer.Reason
}

// The bounds one process holds the self-tests of transfer tries to.
//
// trySelfTestConcurrency is how many run at once. It must equal the number
// of tries the coordinator lets one signer serve in the self-test step at
// once, so an honest hub never meets it: it bounds a hub that breaks that
// rule, and keeps at least one control strand for signing and key
// generation.
//
// trySelfTestBudget is how many requests reach the admission within
// trySelfTestInterval, whatever the admission answers: it bounds the reads
// of the admission as well as the sessions a hub can start.
//
// selfTestDropLogBudget is how many requests left unanswered one process
// describes in full, for each kind selfTestDrops counts; past it, every
// selfTestDropLogInterval-th is.
const (
	trySelfTestConcurrency  = 1
	trySelfTestBudget       = 64
	trySelfTestInterval     = 30 * time.Second
	selfTestDropLogBudget   = 8
	selfTestDropLogInterval = 1024
)

// selfTestGate holds the self-tests of transfer tries this process runs, at
// most trySelfTestConcurrency of them.
type selfTestGate chan struct{}

func newSelfTestGate() selfTestGate { return make(selfTestGate, trySelfTestConcurrency) }

// enter takes a place in the gate, reporting false when every place is
// taken. It never waits: a busy gate is a request left for the hub's repeat.
func (g selfTestGate) enter() bool {
	select {
	case g <- struct{}{}:
		return true
	default:
		return false
	}
}

// leave gives back the place enter took.
func (g selfTestGate) leave() { <-g }

// selfTestDrops counts, for the budget of their log lines, two kinds of
// requests left unanswered, each under a count of its own: the self-test
// requests of transfer tries, and the activation requests whose challenge
// does not decode. A flood of the second kind cannot spend the lines of the
// first.
type selfTestDrops struct {
	seen        atomic.Int64
	undecodable atomic.Int64
}

// drop logs a request left unanswered within the budget, naming the reason
// and nothing the frame carried: a hub can send such requests as often as it
// likes.
func (d *selfTestDrops) drop(reason transfer.Reason) {
	count, speak := within(&d.seen)
	if !speak {
		return
	}

	log.Info().Str("reason", string(reason)).Int64("seen_so_far", count).
		Msg("a self-test request of a transfer try was left unanswered")
}

// undecodableChallenge logs, within a budget of the same shape, an
// activation request whose challenge does not decode. Such a request names
// neither its account nor its key epoch, so it is one of the account's own
// self-test or of a try's alike, and a hub can send it as often as it likes.
// It is a warning: an honest hub never sends one, so an operator should see
// that the hub does.
func (d *selfTestDrops) undecodableChallenge() {
	count, speak := within(&d.undecodable)
	if !speak {
		return
	}

	log.Warn().Str("reason", string(transfer.ReasonChallengeInvalid)).Int64("seen_so_far", count).
		Msg("an activation request whose challenge does not decode was left unanswered")
}

// within counts one request on seen, reporting the running total and
// whether the budget lets its line be written: the first
// selfTestDropLogBudget, then every selfTestDropLogInterval-th.
func within(seen *atomic.Int64) (int64, bool) {
	count := seen.Add(1)

	return count, count <= selfTestDropLogBudget || count%selfTestDropLogInterval == 0
}
