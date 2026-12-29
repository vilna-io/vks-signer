//nolint:testpackage // exercises the unexported retained-offer path (offerRetained, mpcStrand, newMPCQueue) of the session writer.
package announcementresponder

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	workersannouncementresponder "github.com/vilna-io/vks-signer/internal/workers/announcementresponder"
)

func TestRetainedEnvelopeLinkOfferNeverWaitsForFullOutput(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		sess := &session{outbound: make(chan outbound, 1)}
		sess.admission.Store(1)
		sess.outbound <- outbound{}
		finished := make(chan bool, 1)
		go func() {
			finished <- sess.offerRetained(
				t.Context(),
				pairing.SignerFrame{Kind: pairing.SignerFrameEnvelope, Envelope: &pairing.Envelope{}},
			)
		}()
		accepted := takeSettled(t, finished, "retained Link offer blocked on output with no session cancellation")
		require.False(t, accepted, "a full queue reported admission")
		require.Len(t, sess.outbound, 1, "full output grew another queue")
		<-sess.outbound
		require.True(
			t,
			sess.offerRetained(
				t.Context(),
				pairing.SignerFrame{Kind: pairing.SignerFrameEnvelope, Envelope: &pairing.Envelope{}},
			),
			"the freed local slot was not admitted",
		)
		require.Len(t, sess.outbound, 1)
	})
}

func TestRetainedLinkPreservesUnretainedAnswerWait(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		sess := &session{outbound: make(chan outbound, 1)}
		sess.admission.Store(1)
		sess.outbound <- outbound{}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		finished := make(chan struct{})
		go func() {
			sess.offerRetained(
				ctx,
				pairing.SignerFrame{
					Kind:  pairing.SignerFrameError,
					Error: &pairing.ProtocolError{Code: pairing.ErrorControlOverload},
				},
			)
			close(finished)
		}()
		// An hour of the bubble's clock: past any bound this session could
		// put on the wait (its configuration is zero, and the package's
		// longest constant is the one-minute hello skew), so a refusal given up
		// after any timeout would have returned by now.
		time.Sleep(time.Hour)
		synctest.Wait()
		select {
		case <-finished:
			t.Fatal("unretained refusal was silently dropped with a full writer lane")
		default:
		}
		cancel()
		takeSettled(t, finished, "unretained answer ignored session cancellation")
	})
}

// The remote computation boundary panics while the real MPC strand owns a
// published Link. Its deferred join must finish before taskgroup cancellation
// could begin; the output is deliberately full and this context stays live.
func TestMPCErrorDetachesCongestedPublishedLinkBeforeSessionCancellation(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		mpc := &congestedPanicMPC{}
		sess := &session{outbound: make(chan outbound, 1), mpc: newMPCQueue(1), mpcReactions: mpc}
		sess.admission.Store(1)
		sess.outbound <- outbound{}
		require.True(t, sess.mpc.offer(mpcItem{envelope: &pairing.Envelope{}}))
		finished := make(chan error, 1)
		go func() { finished <- sess.mpcStrand(ctx) }()
		synctest.Wait()
		select {
		case err := <-finished:
			require.Error(t, err, "the intentional delivery panic was not propagated")
			require.NoError(t, ctx.Err(), "test must reach deferred detach before cancellation")
		default:
			cancel()
			completionErr := <-finished
			t.Fatalf("MPC error's deferred join waited on session cancellation to free output: %v", completionErr)
		}
	})
}

type congestedPanicMPC struct{ MPCReactions }

func (*congestedPanicMPC) Attach(link workersannouncementresponder.Link) workersannouncementresponder.Attachment {
	done := make(chan struct{})
	go func() {
		link.Send(pairing.SignerFrame{Kind: pairing.SignerFrameEnvelope, Envelope: &pairing.Envelope{}})
		close(done)
	}()

	return idleAttachment{withdrawn: func() { <-done }}
}

func (*congestedPanicMPC) Deliver(context.Context, pairing.Envelope) (*pairing.SignerFrame, error) {
	panic("controlled delivery failure")
}

// idleAttachment has nothing to retransmit: it never comes due, and withdrawing
// it calls the function the test supplies.
type idleAttachment struct{ withdrawn func() }

func (idleAttachment) Retry() {}

func (idleAttachment) Due() time.Duration { return time.Hour }

func (a idleAttachment) Withdraw() {
	if a.withdrawn != nil {
		a.withdrawn()
	}
}
