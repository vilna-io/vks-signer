//nolint:testpackage // exercises the unexported write pump (pump, deliverUnderLease, refuseAdmission, errSettingsChanged) of a session.
package announcementresponder

import (
	"context"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
)

// leasedSession is the session the writer's send path needs, built through the
// same constructor every other test uses so the lease is never missing, with
// the stream it writes to.
func leasedSession(stream Stream) *session {
	sess := newTestSession(1, 1, 1)
	sess.stream = stream
	sess.config.DrainTimeout = 5 * time.Second

	return sess
}

// gatedStream is a stream whose first send BLOCKS until the test releases it,
// which is how the writer is held between taking a frame and putting it on the
// wire without a sleep anywhere.
type gatedStream struct {
	entered chan struct{}
	release chan struct{}
	once    sync.Once
	// observe, when set, records when the gated send entered and returned.
	observe     *sendOrder
	releaseOnce sync.Once

	mu   sync.Mutex
	sent []pairing.SignerFrame
}

func newGatedStream() *gatedStream {
	return &gatedStream{
		entered: make(chan struct{}), release: make(chan struct{}), once: sync.Once{},
		observe: nil, releaseOnce: sync.Once{}, mu: sync.Mutex{}, sent: nil,
	}
}

func (g *gatedStream) Send(frame pairing.SignerFrame) error {
	g.once.Do(func() {
		if g.observe != nil {
			g.observe.record("send-entered")
		}

		close(g.entered)
		<-g.release

		if g.observe != nil {
			g.observe.record("send-returned")
		}
	})

	g.mu.Lock()
	defer g.mu.Unlock()

	g.sent = append(g.sent, frame)

	return nil
}

func (*gatedStream) Recv() (pairing.HubFrame, error) { return pairing.HubFrame{}, nil }

// Close releases a send held in the gate, which is what a real stream's Close
// does to a send held in flow control — and what the shutdown order relies on.
func (g *gatedStream) Close() error {
	g.releaseOnce.Do(func() { close(g.release) })

	return nil
}

func (*gatedStream) ResolveSigners(
	context.Context, []ids.SignerID,
) ([]pairing.SignerBundle, error) {
	return nil, nil
}

// unblock releases the gate without closing the stream, which is how a test
// says "the peer read the frame" rather than "the connection went away".
func (g *gatedStream) unblock() {
	g.releaseOnce.Do(func() { close(g.release) })
}

func (g *gatedStream) written() []pairing.SignerFrame {
	g.mu.Lock()
	defer g.mu.Unlock()

	return append([]pairing.SignerFrame(nil), g.sent...)
}

// The withdrawal's two outcomes, decided by this test rather than by a
// scheduler: it reports whether it got the fence, and it changes nothing when
// it did not.
//
// The lease is held by the TEST here, which is what a send in flight does, so
// the interleaving needs no goroutine and no timing at all. A cancelled
// context is the caller abandoning the shutdown: there is no withdrawal to
// make on its behalf, so the generation is left exactly as it was — and an
// acknowledgement earned under it is still written. Released, the same call
// takes the fence and withdraws.
//
// The DrainTimeout path is the one residual this fence keeps and
// is not exercised here: it stores without the lease on purpose, and it is
// reachable only after a send has ignored a cancelled and closed stream for a
// whole drain budget.
func TestTheWithdrawalReportsWhetherItTookTheFence(t *testing.T) {
	t.Parallel()

	stream := newGatedStream()
	stream.unblock()

	sess := leasedSession(stream)
	earned := sess.admission.Load()

	// Held, exactly as a send in flight holds it.
	sess.sendLease <- struct{}{}

	abandoned, giveUp := context.WithCancel(t.Context())
	giveUp()

	require.False(t, sess.refuseAdmission(abandoned),
		"a withdrawal that never took the lease reported the fence anyway")
	require.Equal(t, earned, sess.admission.Load(),
		"a withdrawal that gave up the fence changed the generation anyway")

	// The send finishes and gives the lease back.
	<-sess.sendLease

	require.True(t, sess.refuseAdmission(t.Context()), "the free lease was not taken")
	require.Equal(t, uint64(0), sess.admission.Load(), "admission survived a fenced withdrawal")
}

// The same pump still writes an acknowledgement whose admission is current,
// which is what makes the test above about the WITHDRAWAL rather than about
// the pump refusing receipts in general.
func TestTheWriterWritesAnAcknowledgementWhoseAdmissionStillStands(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		stream := newGatedStream()
		stream.unblock()

		sess := leasedSession(stream)

		pump := startWritePump(stream, sess.deliverUnderLease)
		defer pump.stop()

		receipt := pairing.SignerFrame{
			Kind:          pairing.SignerFrameRelayAccepted,
			RelayAccepted: &pairing.RelayReceipt{MessageID: ids.MessageID{}, AttemptID: ids.AttemptID{}},
		}

		pump.offer(outbound{frame: receipt, admission: sess.admission.Load()})

		require.NoError(t, takeSettled(t, pump.results, "the pump never finished the frame it was offered"))

		require.Len(t, stream.written(), 1, "an acknowledgement this session may still make was dropped")
	})
}

// While a send holds the lease, the admission it checked CANNOT change.
//
// This is the interval the stamped generation alone could not close: the
// writer read admission, and the shutdown withdrew it before the frame reached
// the stream. The gate here is inside the send itself — the stream double
// blocks in Send while the test drives the withdrawal — and the invariant is
// asserted while that send is in flight.
//
// The withdrawal is a REQUEST for the whole of that window; what the lease
// decides is that it cannot take effect until the send is over. Afterwards the
// acknowledgement earned under the old generation is refused, which is the
// half the Hub feels: it never sees a promise about work this process has
// stopped doing.
func TestAdmissionCannotChangeWhileASendHoldsTheLease(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		order := &sendOrder{mu: sync.Mutex{}, steps: nil}
		stream := newGatedStream()
		stream.observe = order

		sess := leasedSession(stream)
		pump := startWritePump(stream, sess.deliverUnderLease)

		defer pump.stop()

		receipt := pairing.SignerFrame{
			Kind:          pairing.SignerFrameRelayAccepted,
			RelayAccepted: &pairing.RelayReceipt{MessageID: ids.MessageID{}, AttemptID: ids.AttemptID{}},
		}

		earned := sess.admission.Load()

		// The acknowledgement is inside the send, holding the lease.
		pump.offer(outbound{frame: receipt, admission: earned})
		<-stream.entered

		withdrawn := make(chan struct{})
		requested := make(chan struct{})

		go func() {
			defer close(withdrawn)

			close(requested)

			if sess.refuseAdmission(t.Context()) {
				order.record("withdrew")

				return
			}

			order.record("withdrew-without-the-lease")
		}()

		<-requested

		// The withdrawal has reached the lease and waits there once the bubble
		// settled; only then is the invariant read.
		synctest.Wait()

		// The invariant, read while the lease is held by the send: no withdrawal
		// can have taken effect, however long it has been waiting, because taking
		// effect means holding this lease.
		require.Equal(t, earned, sess.admission.Load(),
			"admission changed while a send was between its check and the wire")
		require.True(t, sess.stillAdmitted(outbound{frame: receipt, admission: earned}),
			"the send in flight would now be refused by a rule it already passed")

		stream.unblock()

		require.NoError(t, takeSettled(t, pump.results, "the pump never finished the frame it was offered"))

		takeSettled(t, withdrawn, "the withdrawal never returned after the send released the lease")

		require.Equal(t, []string{"send-entered", "send-returned", "withdrew"}, order.taken(),
			"the withdrawal did not wait for the send it interrupted")

		// And the acknowledgement earned under the generation that has now gone is
		// refused at the wire.
		pump.offer(outbound{frame: receipt, admission: earned})

		require.NoError(t, takeSettled(t, pump.results, "the pump never finished the stale frame"))

		require.Len(t, stream.written(), 1,
			"an acknowledgement earned under a generation this session no longer holds reached the Hub")
	})
}

// sendOrder records the happens-before order of the two operations the lease
// serializes, which is the only way to observe that one waited for the other.
type sendOrder struct {
	mu    sync.Mutex
	steps []string
}

func (o *sendOrder) record(step string) {
	o.mu.Lock()
	defer o.mu.Unlock()

	o.steps = append(o.steps, step)
}

func (o *sendOrder) taken() []string {
	o.mu.Lock()
	defer o.mu.Unlock()

	return append([]string(nil), o.steps...)
}

// The rename sentinel is an ordinary session end. The supervisor classifies on
// the ABSENCE of a terminal wrapper, so this is the assertion that nothing on
// the path from checkRenamed to the run loop marks it as one — a rename that
// ended the process would look, from outside, like a signer that stops every
// time its manager edits a label.
func TestTheRenameSentinelDoesNotEndTheProcess(t *testing.T) {
	t.Parallel()

	wrapped := werr.Wrapf(errSettingsChanged, "running the Hub session")

	require.False(t, endsProcess(wrapped))
	require.ErrorIs(t, wrapped, errSettingsChanged)
}
