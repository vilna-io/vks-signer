//nolint:testpackage // exercises the unexported retained-offer path (offerRetained, mpcStrand, newMPCQueue) of the session writer.
package announcementresponder

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	workersannouncementresponder "github.com/vilna-io/vks-signer/internal/workers/announcementresponder"
)

func TestRetainedEnvelopeLinkOfferNeverWaitsForFullOutput(t *testing.T) {
	t.Parallel()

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
	select {
	case accepted := <-finished:
		require.False(t, accepted, "a full queue reported admission")
	case <-time.After(time.Second):
		t.Fatal("retained Link offer blocked on output with no session cancellation")
	}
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
}

func TestRetainedLinkPreservesUnretainedAnswerWait(t *testing.T) {
	t.Parallel()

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
	select {
	case <-finished:
		t.Fatal("unretained refusal was silently dropped with a full writer lane")
	case <-time.After(20 * time.Millisecond):
	}
	cancel()
	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("unretained answer ignored session cancellation")
	}
}

// The remote computation boundary panics while the real MPC strand owns a
// published Link. Its deferred join must finish before taskgroup cancellation
// could begin; the output is deliberately full and this context stays live.
func TestMPCErrorDetachesCongestedPublishedLinkBeforeSessionCancellation(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	mpc := &congestedPanicMPC{}
	sess := &session{outbound: make(chan outbound, 1), mpc: newMPCQueue(1), mpcReactions: mpc}
	sess.admission.Store(1)
	sess.outbound <- outbound{}
	require.True(t, sess.mpc.offer(mpcItem{envelope: &pairing.Envelope{}}))
	finished := make(chan error, 1)
	go func() { finished <- sess.mpcStrand(ctx) }()
	select {
	case err := <-finished:
		require.Error(t, err, "the intentional delivery panic was not propagated")
		require.NoError(t, ctx.Err(), "test must reach deferred detach before cancellation")
	case <-time.After(time.Second):
		cancel()
		completionErr := <-finished
		t.Fatalf("MPC error's deferred join waited on session cancellation to free output: %v", completionErr)
	}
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
