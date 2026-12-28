//nolint:testpackage // exercises the unexported retryStrand of a session over counting and panicking attachments.
package announcementresponder

import (
	"context"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gokern/taskgroup"
	"github.com/stretchr/testify/require"

	workersannouncementresponder "github.com/vilna-io/vks-signer/internal/workers/announcementresponder"
)

// countingAttachment is always due and counts its passes.
type countingAttachment struct{ passes atomic.Int64 }

func (a *countingAttachment) Retry() { a.passes.Add(1) }

func (*countingAttachment) Due() time.Duration { return time.Millisecond }

func (*countingAttachment) Withdraw() {}

// panickingAttachment is due at once, and its pass is a defect.
type panickingAttachment struct{ idleAttachment }

func (panickingAttachment) Retry() { panic("controlled retry pass failure") }

func (panickingAttachment) Due() time.Duration { return 0 }

var _ workersannouncementresponder.Attachment = (*countingAttachment)(nil)

// A panic in a retry pass is a defect of this process. It must travel in the
// session group's result like a panic in any other session strand, ending the
// group (the sibling strand is cancelled) so the supervisor can end the process
// through its own shutdown sequence, rather than killing it where it stands.
func TestAPanicInARetryPassEndsTheSessionGroupThroughItsResult(t *testing.T) {
	t.Parallel()

	sess := &session{attached: make(chan workersannouncementresponder.Attachment, 1)}
	sess.attached <- panickingAttachment{}

	siblingCancelled := make(chan struct{})
	inner := taskgroup.New()
	inner.AddFunc(sess.retryStrand)
	inner.AddFunc(func(ctx context.Context) error {
		<-ctx.Done()
		close(siblingCancelled)

		return nil
	})

	err := inner.Run(t.Context())

	require.ErrorContains(t, err, "controlled retry pass failure")
	select {
	case <-siblingCancelled:
	default:
		t.Fatal("the sibling strand was not cancelled by the failing retry strand")
	}
}

// The strand offers a pass each time the attachment comes due, and stops cleanly
// with its context; before the MPC strand has published an attachment it only
// waits.
func TestTheRetryStrandPassesWhenDueAndStopsWithItsContext(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		sess := &session{attached: make(chan workersannouncementresponder.Attachment, 1)}
		attachment := &countingAttachment{}
		finished := make(chan error, 1)

		go func() { finished <- sess.retryStrand(ctx) }()

		// An hour of the bubble's clock with nothing attached: the strand
		// only waits.
		time.Sleep(time.Hour)
		synctest.Wait()

		select {
		case err := <-finished:
			t.Fatalf("the strand returned before an attachment was published: %v", err)
		default:
		}

		sess.attached <- attachment

		// One pass per Due interval.
		time.Sleep(2 * attachment.Due())
		synctest.Wait()
		require.Equal(t, int64(2), attachment.passes.Load(),
			"an attachment that is always due was not passed once per interval")

		cancel()
		require.NoError(t, <-finished)
	})
}
