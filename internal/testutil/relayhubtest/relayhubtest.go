// Package relayhubtest is a Hub relay test double carrying the V1 semantics the
// signer's relay plane depends on, and only those.
//
// It is shared because more than one suite drives it: the crypto adapter's
// three-runtime ceremony proof, and the product-path tests that run the same
// ceremony through the worker and a real database.
package relayhubtest

import (
	"context"
	"maps"
	"sync"
	"time"

	"github.com/vilna-io/vks-core/envelope"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	workersannouncementresponder "github.com/vilna-io/vks-signer/internal/workers/announcementresponder"
)

// Plane is the recipient's relay plane as this hub reaches it, and it is
// deliberately an interface rather than the registry itself: production hands
// an inbound envelope to the COMPOSED plane — the one that also records what a
// refusal ended — so a harness wired straight to the registry would leave that
// wrapper untested in every suite that uses this double.
type Plane interface {
	Deliver(ctx context.Context, value pairing.Envelope) (*pairing.SignerFrame, error)
	Stored(ctx context.Context, receipt pairing.RelayReceipt) error
}

// Hub is a Hub relay with the V1 semantics the signer's relay plane depends
// on, and only those: a durable-ish spool keyed by message id, RelayStored to
// the sender after the insert, redelivery to the recipient until it answers
// RelayAccepted, and the ungated directory.
//
// It performs no validation of its own — it is not a participant and cannot
// read an envelope — which is exactly what makes it a fair harness: every
// refusal the test observes is the RECIPIENT's.
type Hub struct {
	mu       sync.Mutex
	relays   map[ids.SignerID]Plane
	bundles  map[ids.SignerID]pairing.SignerBundle
	spool    []Spool
	refusals []pairing.ProtocolError
	answers  []pairing.Answer

	wake chan struct{}
}

// Spool is one durable relay row: the exact bytes, its recipient, and
// whether the recipient has admitted it.
type Spool struct {
	envelope  pairing.Envelope
	recipient ids.SignerID
	accepted  bool
	// offeredAt is when the Serve loop last pushed this row at its recipient.
	offeredAt time.Time
}

// Envelope reports the exact sealed frame this relay row carries, for a test
// that asserts what a signer put on the wire — the correlation axes of the
// header, not the ciphertext, which the hub cannot and does not read.
func (s Spool) Envelope() pairing.Envelope { return s.envelope }

// Accepted reports whether the recipient has admitted this row. A row that is
// not accepted is one the hub is still redelivering, which is what a test of
// hold-and-redeliver has to be able to see.
func (s Spool) Accepted() bool { return s.accepted }

// New builds an empty relay with no signer enrolled.
func New() *Hub {
	return &Hub{
		mu:       sync.Mutex{},
		relays:   make(map[ids.SignerID]Plane),
		bundles:  make(map[ids.SignerID]pairing.SignerBundle),
		spool:    nil,
		refusals: nil,
		answers:  nil,
		wake:     make(chan struct{}, 1),
	}
}

// ResolveSigners answers the catalogue, ungated, exactly as the Hub does.
func (h *Hub) ResolveSigners(
	_ context.Context, signerIDs []ids.SignerID,
) ([]pairing.SignerBundle, error) {
	h.mu.Lock()
	defer h.mu.Unlock()

	bundles := make([]pairing.SignerBundle, 0, len(signerIDs))
	for _, id := range signerIDs {
		if bundle, known := h.bundles[id]; known {
			bundles = append(bundles, bundle)
		}
	}

	return bundles, nil
}

// Enrol adds one signer to the catalogue and to the routing table.
func (h *Hub) Enrol(
	signerID ids.SignerID,
	relay Plane,
	identityKey []byte,
	encryptionKey envelope.EncryptionPublicKey,
) {
	h.mu.Lock()
	defer h.mu.Unlock()

	h.relays[signerID] = relay
	h.bundles[signerID] = pairing.SignerBundle{
		SignerID: signerID, IdentityPublicKey: identityKey, EncryptionPublicKey: encryptionKey,
	}
}

// deliveryTick is how often this hub retries whatever it has not seen accepted
// yet. It is far shorter than the Hub's own five seconds so a ceremony under
// test finishes in a test's time rather than a deployment's.
const deliveryTick = 2 * time.Millisecond

// redeliveryGap is the least time between two pushes of one unaccepted row.
// Every push is answered with an acknowledgement through the recipient's
// bounded outbound lane, so a row pushed on every tick floods that lane with
// duplicate acknowledgements whenever the recipient's writer is slower than
// the tick, and the lane then refuses the recipient's own new envelopes.
const redeliveryGap = 50 * time.Millisecond

// Serve runs the delivery loop until ctx ends. One loop for the whole hub is
// enough: every recipient's own admission is serialized by its relay plane.
func (h *Hub) Serve(ctx context.Context) {
	ticker := time.NewTicker(deliveryTick)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-h.wake:
		case <-ticker.C:
		}

		h.deliverPending(ctx)
	}
}

// Link is one signer's session as the relay plane sees it.
func (h *Hub) Link(self ids.SignerID) workersannouncementresponder.Link {
	return workersannouncementresponder.Link{
		Send: func(frame pairing.SignerFrame) bool {
			h.submit(self, frame)

			return true
		},
		Await:     nil,
		Directory: h,
	}
}

// Substitute makes the directory answer for one signer with another's
// encryption key, which is the untrusted Hub's own attack on the roster.
func (h *Hub) Substitute(signerID ids.SignerID, encryptionKey envelope.EncryptionPublicKey) {
	h.mu.Lock()
	defer h.mu.Unlock()

	bundle := h.bundles[signerID]
	bundle.EncryptionPublicKey = encryptionKey
	h.bundles[signerID] = bundle
}

// Spooled reports every envelope this hub was ever handed.
func (h *Hub) Spooled() []Spool {
	h.mu.Lock()
	defer h.mu.Unlock()

	return append([]Spool(nil), h.spool...)
}

// SpooledFrom reports every envelope this hub was handed by sender:
// narrower than Spooled(), and the one a test gating on ONE signer's own
// progress needs -- a shared hub's spool fills as soon as ANY signer in a
// multi-party ceremony reaches the relay, not necessarily the one the test
// is about. A spool entry attributed to a sender implies that sender's
// native attempt is already registered with its own relay plane: sending an
// envelope is something only a computation already open can do.
func (h *Hub) SpooledFrom(sender ids.SignerID) []Spool {
	h.mu.Lock()
	defer h.mu.Unlock()

	matched := make([]Spool, 0, len(h.spool))

	for _, entry := range h.spool {
		if entry.envelope.SenderSignerID == sender {
			matched = append(matched, entry)
		}
	}

	return matched
}

// SpooledTo reports every envelope this hub holds FOR recipient, in the order
// it was handed them.
//
// The mirror of SpooledFrom, and needed for the same reason: a shared spool
// fills as soon as any party reaches the relay, so a test about ONE recipient
// — an envelope that outran the runtime it is addressed to — cannot ask the
// whole spool without accepting a message between two other parties as its
// premise.
func (h *Hub) SpooledTo(recipient ids.SignerID) []Spool {
	h.mu.Lock()
	defer h.mu.Unlock()

	matched := make([]Spool, 0, len(h.spool))

	for _, entry := range h.spool {
		if entry.recipient == recipient {
			matched = append(matched, entry)
		}
	}

	return matched
}

// Refused reports every stream error a recipient sent about an envelope.
//
// A successful ceremony produces NONE, including the last redelivery that
// races the recipient releasing its attempt.
func (h *Hub) Refused() []pairing.ProtocolError {
	h.mu.Lock()
	defer h.mu.Unlock()

	return append([]pairing.ProtocolError(nil), h.refusals...)
}

// Answered reports every answer a recipient sent about an envelope's attempt.
//
// A successful ceremony produces NONE: an attempt that finished well is
// answered with silence, never with a refusal that would ask for a new run.
func (h *Hub) Answered() []pairing.Answer {
	h.mu.Lock()
	defer h.mu.Unlock()

	return append([]pairing.Answer(nil), h.answers...)
}

// submit is the sender's ingress: an envelope is spooled and confirmed, and a
// receipt, a stream error or an answer is recorded.
//
//nolint:exhaustive // the default arm covers every class this plane does not carry.
func (h *Hub) submit(sender ids.SignerID, frame pairing.SignerFrame) {
	switch frame.Kind {
	case pairing.SignerFrameEnvelope:
		h.store(sender, *frame.Envelope)
	case pairing.SignerFrameRelayAccepted:
		h.complete(*frame.RelayAccepted)
	case pairing.SignerFrameError:
		h.mu.Lock()
		h.refusals = append(h.refusals, *frame.Error)
		h.mu.Unlock()
	case pairing.SignerFrameAnswer:
		h.mu.Lock()
		h.answers = append(h.answers, *frame.Answer)
		h.mu.Unlock()
	default:
		// Nothing else crosses this plane.
	}
}

// store inserts one envelope idempotently and confirms it to its sender. The
// receipt comes strictly after the insert, as the contract requires.
func (h *Hub) store(sender ids.SignerID, env pairing.Envelope) {
	h.mu.Lock()

	known := false

	for _, row := range h.spool {
		if row.envelope.MessageID == env.MessageID {
			known = true

			break
		}
	}

	if !known {
		h.spool = append(h.spool, Spool{
			envelope: env, recipient: env.RecipientSignerID, accepted: false, offeredAt: time.Time{},
		})
	}

	relay := h.relays[sender]
	h.mu.Unlock()

	if relay != nil {
		_ = relay.Stored(context.Background(),
			pairing.RelayReceipt{MessageID: env.MessageID, AttemptID: env.AttemptID})
	}

	h.nudge()
}

// complete marks one delivery done, on the triple the contract names.
func (h *Hub) complete(receipt pairing.RelayReceipt) {
	h.mu.Lock()
	defer h.mu.Unlock()

	for index := range h.spool {
		row := &h.spool[index]
		if row.envelope.MessageID == receipt.MessageID && row.envelope.AttemptID == receipt.AttemptID {
			row.accepted = true
		}
	}
}

// deliverPending pushes every unaccepted envelope at its recipient once.
func (h *Hub) deliverPending(ctx context.Context) {
	h.mu.Lock()
	pending := make([]Spool, 0, len(h.spool))
	now := time.Now()

	for index := range h.spool {
		row := &h.spool[index]
		if !row.accepted && now.Sub(row.offeredAt) >= redeliveryGap {
			row.offeredAt = now
			pending = append(pending, *row)
		}
	}

	relays := make(map[ids.SignerID]Plane, len(h.relays))
	maps.Copy(relays, h.relays)

	h.mu.Unlock()

	for _, row := range pending {
		relay := relays[row.recipient]
		if relay == nil {
			continue
		}

		answer, err := relay.Deliver(ctx, row.envelope)
		if err != nil || answer == nil {
			continue
		}

		h.submit(row.recipient, *answer)
	}
}

func (h *Hub) nudge() {
	select {
	case h.wake <- struct{}{}:
	default:
	}
}
