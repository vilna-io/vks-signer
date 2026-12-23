package announcementresponder

import (
	"context"
	"errors"
	"time"

	"github.com/gokern/panics"
	"github.com/gokern/werr/v2"
	"github.com/rs/zerolog/log"

	"github.com/vilna-io/vks-signer/internal/domain/pairing"
)

// writeLoop serializes outbound frames and uses its ticker to enforce liveness
// and reread settings. The blocked reader cannot perform these timed checks.
//
// The pump performs blocking Send calls separately. Keeping writes out of this
// loop lets it enforce deadlines even when a peer stops reading.
func (s *session) writeLoop(ctx context.Context) error {
	ticker := time.NewTicker(s.config.HeartbeatInterval)
	defer ticker.Stop()

	pump := startWritePump(s.stream, s.deliverUnderLease)
	defer pump.stop()

	for ctx.Err() == nil {
		err := s.pump(ctx, pump, ticker)
		if err != nil {
			return err
		}
	}

	return nil
}

// pump advances the writer by one step: it waits out a write already in the
// pump's hands, or offers the next one.
func (s *session) pump(ctx context.Context, pump *writePump, ticker *time.Ticker) error {
	if pump.busy() {
		return s.awaitWrite(ctx, pump, ticker)
	}

	return s.offerWrite(ctx, pump, ticker)
}

// awaitWrite waits out a write already handed to the pump. Nothing new is
// offered while one is in flight — the stream allows one sender — but the
// liveness deadline is still checked on every tick, which is the whole reason
// the write is not done inline.
func (s *session) awaitWrite(ctx context.Context, pump *writePump, ticker *time.Ticker) error {
	select {
	case <-ctx.Done():
		return nil

	case err := <-pump.results:
		// Idle again only here, where the result was actually taken: select
		// evaluates every channel expression before it chooses an arm, so a
		// pump that marked itself idle while yielding its channel would go
		// idle on a tick that read nothing.
		pump.settle()

		if err != nil {
			return werr.Wrapf(err, "writing to the Hub")
		}

		return nil

	case <-ticker.C:
		return s.onTick(ctx)
	}
}

// offerWrite hands the pump the next frame: whatever the session produced, or
// this signer's own heartbeat when the timer says so.
func (s *session) offerWrite(ctx context.Context, pump *writePump, ticker *time.Ticker) error {
	select {
	case <-ctx.Done():
		return nil

	case request := <-directoryRequests(s.stream):
		pump.offer(outbound{frame: s.stamped(request), admission: s.admission.Load()})

		return nil

	case item := <-s.outbound:
		pump.offer(item)

		return nil

	case item := <-s.paced:
		pump.offer(item)

		return nil

	case <-ticker.C:
		err := s.checkLiveness()
		if err != nil {
			return err
		}

		// The beat is offered BEFORE the settings read, and the order is the
		// whole of it. The read is the first thing on this loop that ever
		// touched a database, and a read in front of the beat spends its whole
		// budget between two beats: measured, a read parked for one interval
		// cost 6 of 10 beats in a twenty-tick window. In deployment numbers
		// that pushes a 10-second cadence past the Hub's 30-second idle close,
		// so a slow local database would end the session, and the reconnect
		// would go through that same database. The beat is also what the
		// outbound lane waits behind, so relay and control frames were paying
		// the same bill.
		pump.offer(outbound{frame: s.heartbeat(), admission: s.admission.Load()})

		return s.checkRenamed(ctx)
	}
}

// onTick is everything the session does on its own timer: the Hub's silence is
// measured, and this signer's own name is re-read.
//
// Both live here for the same reason the deadline does. The writer is the only
// task that wakes on a clock, and the architecture fixes the session's task set
// at five, so a sixth task to watch a row would be a task the
// design does not have.
//
// This is the arm with a write already in the pump's hands, where there is no
// beat to offer between the two: the other arm runs the same pair with the
// beat between them, for the reason written there.
func (s *session) onTick(ctx context.Context) error {
	err := s.checkLiveness()
	if err != nil {
		return err
	}

	return s.checkRenamed(ctx)
}

// checkRenamed ends the session when the name it announced is no longer the
// name its manager holds.
//
// This is the whole rename mechanism, and it is a READ because it has to be:
// the API process and this one share a database and nothing else -- no signal,
// no queue, no command table -- so the only way a manager's PUT reaches a live
// session is for the session to look. Ending is what makes the change take
// effect: the hello of the session that replaces this one announces the new
// name, and there is no other frame in the relay contract that could.
//
// It ends the session and NOT the process (errSettingsChanged is wrapped by
// nothing terminal), so the supervisor reconnects with the backoff of an
// established session rather than of one that never connected.
//
// A read that fails is logged and ignored. The session is live and the Hub is
// answering; a database that is briefly away says nothing about either, and
// dropping a working connection over it would turn a local blip into a
// reconnect storm. An ABSENT row is not a rename either: nothing was renamed
// to nothing, and there is no new name a next hello could announce.
func (s *session) checkRenamed(ctx context.Context) error {
	// Limit a settings read to a quarter of the heartbeat interval so a stalled
	// database call cannot consume the writer's entire cadence.
	bounded, release := context.WithTimeout(ctx, s.config.HeartbeatInterval/settingsReadShare)
	defer release()

	settings, found, err := s.settings.Get(bounded)
	if err != nil {
		log.Warn().Err(err).Uint64("session_generation", s.generation).
			Msg("re-reading this signer's name failed; the session continues and the next tick reads again")

		return nil
	}

	if !found || string(settings.Name) == s.announcedName {
		return nil
	}

	// Both names are in the reason, and they belong there: the supervisor logs
	// this cause when it reconnects, a name is not a secret, and an operator
	// watching session churn wants to know which edit caused it.
	return werr.Wrapf(
		errSettingsChanged,
		"this session announced %q, its manager now holds %q",
		s.announcedName,
		settings.Name,
	)
}

// writePump owns one blocking-write goroutine per session, never per frame.
// The writer joins it before returning.
type writePump struct {
	stream  Stream
	writes  chan outbound
	results chan error
	stopped chan struct{}

	// deliver is the session's own send path: the admission check and the
	// stream send, under one lease. It is a function rather than a copied flag
	// because the answer changes underneath a frame that is already queued --
	// which is the whole point of asking it there.
	deliver func(outbound) error

	// inFlight is read and written by the writer task alone, which is the one
	// goroutine that offers frames and reads results.
	inFlight bool
}

func startWritePump(stream Stream, deliver func(outbound) error) *writePump {
	pump := &writePump{
		stream: stream,
		// Capacity one, and never more than one frame outstanding: a frame is
		// offered only once the previous result has been read, so the offer
		// never blocks and the pump never holds a backlog.
		writes:   make(chan outbound, 1),
		results:  make(chan error, 1),
		stopped:  make(chan struct{}),
		deliver:  deliver,
		inFlight: false,
	}

	go pump.run()

	return pump
}

func (p *writePump) run() {
	defer close(p.stopped)

	for item := range p.writes {
		// A panic inside the adapter is a bug in this process and must reach
		// the task group, which only sees what the writer task returns.
		// Contained here, it travels as an error the supervisor's own
		// classification already ends the process on.
		p.results <- panics.CatchError(func() error { return p.deliver(item) })
	}
}

func (p *writePump) busy() bool { return p.inFlight }

func (p *writePump) offer(item outbound) {
	p.writes <- item
	p.inFlight = true
}

// settle marks the pump idle. It is called by the writer task when it has
// taken a result, and by nobody else.
func (p *writePump) settle() { p.inFlight = false }

// stop retires the pump's goroutine deterministically.
//
// Closing the channel alone is not enough while a write is in flight: the
// goroutine is inside Send and will not look at the channel again until it
// returns. Closing the stream is what unblocks it, it is safe from any
// goroutine and it is idempotent, so the session's own close is unaffected.
func (p *writePump) stop() {
	close(p.writes)

	if p.inFlight {
		_ = p.stream.Close()
	}

	<-p.stopped
}

// checkLiveness ends the session when the Hub has stopped answering. A timeout
// is an ordinary reconnect rather than any kind of failure.
func (s *session) checkLiveness() error {
	silence := s.clock().Sub(time.Unix(0, s.lastInbound.Load()))
	if silence > s.config.HeartbeatTimeout {
		return werr.Wrapf(errHeartbeatTimeout, "nothing arrived for %s", silence)
	}

	return nil
}

// heartbeat is this signer's own beat for the current session.
func (s *session) heartbeat() pairing.SignerFrame {
	//nolint:exhaustruct_v5 // a tagged union: the kind names the one arm that is set.
	return pairing.SignerFrame{
		Kind: pairing.SignerFrameHeartbeat,
		Heartbeat: &pairing.Heartbeat{
			SignerID:          s.signerID,
			SessionGeneration: s.generation,
			SentAtUnixMs:      s.clock().UnixMilli(),
		},
	}
}

// settingsReadShare is the fraction of one heartbeat interval the tick-time
// settings read may spend. Named rather than inlined because it is the whole
// promise the read makes to the loop it runs on.
const settingsReadShare = 4

// errHeartbeatTimeout ends a session the Hub stopped answering.
var errHeartbeatTimeout = errors.New("the Hub stopped answering")

// errSettingsChanged ends a session whose announced name has been changed
// underneath it. Like the timeout above it is an ordinary session end and
// nothing wraps it as terminal, so the process reconnects and the next hello
// announces what the manager set.
var errSettingsChanged = errors.New("this signer's settings changed")

func directoryRequests(stream Stream) <-chan pairing.SignerFrame {
	source, ok := stream.(DirectoryRequestSource)
	if !ok {
		return nil
	}

	return source.DirectoryRequests()
}
