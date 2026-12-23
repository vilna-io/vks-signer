package announcementresponder

import (
	"context"
	"crypto/ed25519"
	"sync"
	"time"

	"github.com/gokern/panics"
	"github.com/rs/zerolog/log"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
)

// lineageRequestBudget is how many vaults one session may ask about, on the
// Hub's prompting, within one vault.LineageRequestInterval. It bounds the
// memory of requests, and with it the node's own requests: whatever vault ids
// the Hub makes the node ask about, a session sends at most this many such
// requests per interval, and a request for a further vault is refused until an
// earlier one's interval has passed. The node holds far fewer vaults in flight
// than this -- at most vault.MaxUndecidedJoining joining vaults and
// vault.MaxHeldLineages held lineages -- so only a Hub naming vaults the node
// has no use for spends it. The requests a session makes on its own when it
// attaches, one per vault restored from a backup, are the node's own list and
// do not count against it.
const lineageRequestBudget = 128

// VaultPlaneStore is what the vault plane reads when a session attaches: the
// conflicts the node recorded, for the Hub to be told again, and the vaults
// restored from a backup -- those the node gave up its seat in left out --
// whose lineage the node asks for again.
type VaultPlaneStore interface {
	RestoredVaults(ctx context.Context) ([]ids.VaultID, error)
	Conflicts(ctx context.Context) ([]vault.VaultConflict, error)
}

// VaultPlaneReads is a VaultPlaneStore made of the two stores that hold its
// halves.
type VaultPlaneReads struct {
	Restored interface {
		RestoredVaults(ctx context.Context) ([]ids.VaultID, error)
	}
	Recorded interface {
		Conflicts(ctx context.Context) ([]vault.VaultConflict, error)
	}
}

func (r VaultPlaneReads) RestoredVaults(ctx context.Context) ([]ids.VaultID, error) {
	return r.Restored.RestoredVaults(ctx) //nolint:wrapcheck // the store names its own failure.
}

func (r VaultPlaneReads) Conflicts(ctx context.Context) ([]vault.VaultConflict, error) {
	return r.Recorded.Conflicts(ctx) //nolint:wrapcheck // the store names its own failure.
}

// VaultAttachment is one session's publication to the vault plane. Withdraw
// unpublishes it: every later request and report answers false until the next
// session attaches. Withdrawing twice, or after a later session attached, is
// harmless.
//
// Failed delivers the contained panic of the attachment's attach pass, if the
// pass panicked, and nothing otherwise. The pass runs on a goroutine of its
// own, so this is how a defect in it reaches the session's strand and ends
// the session the way a strand's own panic does.
type VaultAttachment interface {
	Withdraw()
	Failed() <-chan error
}

// VaultPlane is how the node asks the Hub about its vaults and reports what it
// found: lineage requests and conflict reports, through whichever session is
// attached. It owns no transport and keeps nothing across sessions but the
// attachment itself; the memory of which vaults a session already asked about
// starts empty with every attachment and goes with its withdrawal.
//
// Two paths send. A worker's request or report never waits on the Hub: the
// session's link refuses a frame its outbound lane cannot take at once, and a
// refused request or report is not made -- nothing reached the Hub, so
// nothing is spent. The attach pass, which repeats what the node holds on
// every connect, runs on a goroutine of its own and waits for the writer
// instead, so every item reaches the Hub however many there are; a Hub that
// never reads costs that one parked goroutine, which the session's end, the
// attachment's withdrawal or its replacement releases.
//
// RequestLineage and ReportConflict are called from worker goroutines while a
// session attaches or withdraws; one lock guards the attachment and its
// memory, and no send and no wait happens under it.
type VaultPlane struct {
	store VaultPlaneStore
	now   func() time.Time

	mu      sync.Mutex
	current *vaultAttachment
}

func NewVaultPlane(store VaultPlaneStore, now func() time.Time) *VaultPlane {
	return &VaultPlane{store: store, now: now, mu: sync.Mutex{}, current: nil}
}

// Attach publishes one session, replacing any earlier one, and starts the
// attach pass: each recorded conflict, then a lineage request for each vault
// restored from a backup, in the order the store returns them. It returns at
// once. A read that fails costs only its half of the pass; the session is
// published either way, and the next one repeats the pass.
func (p *VaultPlane) Attach(ctx context.Context, link Link) VaultAttachment {
	passCtx, cancel := context.WithCancel(ctx)
	attached := &vaultAttachment{
		plane: p, link: link, asked: make(map[ids.VaultID]askedAt), cancel: cancel, done: make(chan struct{}),
		failed: make(chan error, 1),
	}

	p.mu.Lock()
	replaced := p.current
	p.current = attached
	p.mu.Unlock()

	if replaced != nil {
		// Its own withdrawal waits for its pass; this only stops it sending.
		replaced.cancel()
	}

	//lint:workers joined by the attachment's Withdraw, which the session's vault strand calls as the session ends
	go attached.pass(passCtx)

	return attached
}

// RequestLineage asks the Hub for one vault's lineage through the attached
// session: false when none is attached, when this session asked about the
// vault less than vault.LineageRequestInterval ago by the plane's clock -- the
// attach pass's request for the vault counts from the moment it reserved it --
// when the session already asked about lineageRequestBudget other vaults
// within that interval, or when the session's lane did not take the request.
func (p *VaultPlane) RequestLineage(vaultID ids.VaultID) bool {
	attached := p.published()
	if attached == nil {
		return false
	}

	return p.requestThrough(attached, vaultID, askOnPrompt, attached.link.Send)
}

// ReportConflict reports one recorded conflict of a vault through the
// attached session: false when none is attached, when the conflict is not
// one the contract can carry -- a version of another vault, an empty
// manifest, a missing, surplus or malformed decision -- or when the session's
// lane did not take the report.
func (p *VaultPlane) ReportConflict(vaultID ids.VaultID, conflict vault.Conflict) bool {
	attached := p.published()
	if attached == nil {
		return false
	}

	return p.reportThrough(attached, vaultID, conflict, attached.link.Send)
}

func (p *VaultPlane) published() *vaultAttachment {
	p.mu.Lock()
	defer p.mu.Unlock()

	return p.current
}

// reportRecorded sends every recorded conflict through send, and reports
// whether the pass may go on: false once send failed, which means the session
// ended or the attachment was withdrawn or replaced.
func (p *VaultPlane) reportRecorded(
	ctx context.Context, attached *vaultAttachment, send FrameSink,
) bool {
	conflicts, err := p.store.Conflicts(ctx)
	if err != nil {
		log.Warn().Ctx(ctx).Err(err).Msg("could not read the recorded vault conflicts, reporting them next session")

		return ctx.Err() == nil
	}

	for i, recorded := range conflicts {
		report, complete := conflictReport(recorded.VaultID, recorded.Conflict)
		if !complete {
			logIncomplete(recorded.VaultID)

			continue
		}

		if !p.sendReport(attached, report, send) {
			logStopped(ctx, "vault conflicts", len(conflicts)-i)

			return false
		}
	}

	return true
}

func (p *VaultPlane) askForRestored(ctx context.Context, attached *vaultAttachment, send FrameSink) {
	restored, err := p.store.RestoredVaults(ctx)
	if err != nil {
		log.Warn().Ctx(ctx).Err(err).Msg("could not read the restored vaults, asking for their lineage next session")

		return
	}

	for i, vaultID := range restored {
		if ctx.Err() != nil || p.published() != attached {
			logStopped(ctx, "restored vault lineage requests", len(restored)-i)

			return
		}

		// A vault asked about within the interval -- by a worker while the
		// pass waited -- is not asked about twice; that is not a failure.
		p.requestThrough(attached, vaultID, askOnAttach, send)
	}
}

// logStopped records that a pass ended with items unsent because its session
// ended or its attachment was withdrawn or replaced; the next session sends
// them.
func logStopped(ctx context.Context, what string, unsent int) {
	log.Debug().Ctx(ctx).Int("unsent", unsent).Str("items", what).
		Msg("the vault attach pass stopped with its session, sending the rest next session")
}

func logIncomplete(vaultID ids.VaultID) {
	log.Warn().Str("vault_id", vaultID.String()).
		Msg("a recorded vault conflict cannot be reported whole, not reporting it")
}

// requestThrough spends the vault's interval under the lock, sends outside
// it through send, and gives the interval back if the frame was not taken,
// so a send never holds up the workers asking about other vaults. A request
// that was taken is stamped again at the moment it was, so a request that
// waited for the writer still keeps the full interval after it left.
func (p *VaultPlane) requestThrough(
	attached *vaultAttachment, vaultID ids.VaultID, why askReason, send FrameSink,
) bool {
	if vaultID.IsZero() {
		return false
	}

	reservation, reserved := p.reserve(attached, vaultID, why)
	if !reserved {
		return false
	}

	//nolint:exhaustruct_v5 // a tagged union: the kind names the one arm that is set.
	sent := send(pairing.SignerFrame{
		Kind:           pairing.SignerFrameVaultLineageRequest,
		LineageRequest: &pairing.VaultLineageRequest{VaultID: vaultID},
	})

	if sent {
		p.confirm(attached, vaultID, reservation)
	} else {
		p.release(attached, vaultID, reservation)
	}

	return sent
}

// reserve records a request for vaultID now, if this attachment is still the
// published one and the vault's interval -- and, for a request the Hub
// prompted, the session's budget -- allow it.
func (p *VaultPlane) reserve(attached *vaultAttachment, vaultID ids.VaultID, why askReason) (askedAt, bool) {
	refused := askedAt{at: time.Time{}, budgeted: false}

	p.mu.Lock()
	defer p.mu.Unlock()

	if p.current != attached {
		return refused, false
	}

	now := p.now()

	last, asked := attached.asked[vaultID]
	if asked && now.Sub(last.at) < vault.LineageRequestInterval {
		return refused, false
	}

	budgeted := why == askOnPrompt
	if budgeted && !asked && attached.budgetSpent() >= lineageRequestBudget {
		attached.forgetExpired(now)

		if attached.budgetSpent() >= lineageRequestBudget {
			return refused, false
		}
	}

	reservation := askedAt{at: now, budgeted: budgeted}
	attached.asked[vaultID] = reservation

	return reservation, true
}

// confirm stamps a reservation whose request was taken with the moment it
// was, so a request that waited for the writer keeps the full interval after
// it left -- unless a later request for the vault replaced it meanwhile.
func (p *VaultPlane) confirm(attached *vaultAttachment, vaultID ids.VaultID, reservation askedAt) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if attached.holds(vaultID, reservation) {
		attached.asked[vaultID] = askedAt{at: p.now(), budgeted: reservation.budgeted}
	}
}

// release gives back a reservation whose request was not taken, unless a
// later request for the vault replaced it meanwhile.
func (p *VaultPlane) release(attached *vaultAttachment, vaultID ids.VaultID, reservation askedAt) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if attached.holds(vaultID, reservation) {
		delete(attached.asked, vaultID)
	}
}

func (p *VaultPlane) reportThrough(
	attached *vaultAttachment, vaultID ids.VaultID, conflict vault.Conflict, send FrameSink,
) bool {
	report, complete := conflictReport(vaultID, conflict)
	if !complete {
		logIncomplete(vaultID)

		return false
	}

	return p.sendReport(attached, report, send)
}

func (p *VaultPlane) sendReport(attached *vaultAttachment, report pairing.VaultConflictReport, send FrameSink) bool {
	if p.published() != attached {
		return false
	}

	//nolint:exhaustruct_v5 // a tagged union: the kind names the one arm that is set.
	return send(pairing.SignerFrame{
		Kind:           pairing.SignerFrameVaultConflictReport,
		ConflictReport: &report,
	})
}

// vaultAttachment is one session's link, the lineage requests made through
// it and its attach pass. asked is guarded by the plane's lock.
type vaultAttachment struct {
	plane *VaultPlane
	link  Link
	asked map[ids.VaultID]askedAt

	// cancel stops the attach pass; done is closed when it has returned, a
	// panic included; failed holds the pass's contained panic, if any.
	cancel context.CancelFunc
	done   chan struct{}
	failed chan error
}

// askReason is why a lineage request is made: on the Hub's prompting, which
// the budget bounds, or by the node itself for a vault restored from a backup.
type askReason uint8

const (
	askOnPrompt askReason = iota
	askOnAttach
)

// askedAt is when a session asked about a vault, and whether the request
// counted against lineageRequestBudget.
type askedAt struct {
	at       time.Time
	budgeted bool
}

// Withdraw unpublishes this attachment if it is still the published one,
// forgets its requests, stops its attach pass and waits for the pass to
// return, so nothing of the attachment outlives it.
func (a *vaultAttachment) Withdraw() {
	a.plane.mu.Lock()
	if a.plane.current == a {
		a.plane.current = nil
	}

	clear(a.asked)
	a.plane.mu.Unlock()

	a.cancel()
	<-a.done
}

// Failed delivers the attach pass's contained panic, if it panicked.
func (a *vaultAttachment) Failed() <-chan error { return a.failed }

// pass runs the attach pass contained, as the session's strands run their
// work: a panic in it -- a store read, the link -- is recovered here and
// handed to Failed instead of killing the process where it stands, and done
// is closed either way, so Withdraw never waits on a pass that died.
func (a *vaultAttachment) pass(ctx context.Context) {
	defer close(a.done)

	caught := panics.CatchError(func() error {
		a.run(ctx)

		return nil
	})
	if caught != nil {
		a.failed <- caught
	}
}

// run sends the attach pass. It waits for the writer when the session offers
// a waiting path, and otherwise offers each frame once.
func (a *vaultAttachment) run(ctx context.Context) {
	send := a.link.Send
	if a.link.Await != nil {
		send = func(frame pairing.SignerFrame) bool { return a.link.Await(ctx, frame) }
	}

	if !a.plane.reportRecorded(ctx, a, send) {
		return
	}

	a.plane.askForRestored(ctx, a, send)
}

// holds reports whether reservation is still this attachment's request for
// vaultID. The plane's lock is held.
func (a *vaultAttachment) holds(vaultID ids.VaultID, reservation askedAt) bool {
	held, asked := a.asked[vaultID]

	return asked && held.budgeted == reservation.budgeted && held.at.Equal(reservation.at)
}

// budgetSpent counts the remembered requests that count against the budget.
func (a *vaultAttachment) budgetSpent() int {
	spent := 0

	for _, asked := range a.asked {
		if asked.budgeted {
			spent++
		}
	}

	return spent
}

// forgetExpired drops the requests whose interval has passed. A request
// stamped after now -- the clock stepped back -- stays until the clock passes
// it again, so a step back never lets a vault be asked about early.
func (a *vaultAttachment) forgetExpired(now time.Time) {
	for vaultID, asked := range a.asked {
		if now.Sub(asked.at) >= vault.LineageRequestInterval {
			delete(a.asked, vaultID)
		}
	}
}

// conflictReport renders a recorded conflict as the relay carries it: each
// version's exact canonical manifest with every stored decision, as signed.
//
// It refuses every entry that breaks a rule the relay contract sets for a
// report -- an empty manifest, more decisions than participants, a decision
// with no artifact, a signature that is not an identity signature's size or a
// key that is not an identity key's -- and an entry of another vault, so such
// a stored conflict is skipped here and never reaches the session's writer,
// where a frame that does not encode would end the session.
func conflictReport(vaultID ids.VaultID, conflict vault.Conflict) (pairing.VaultConflictReport, bool) {
	own, ownComplete := versionFrame(vaultID, conflict.Own)
	conflicting, conflictingComplete := versionFrame(vaultID, conflict.Conflicting)

	return pairing.VaultConflictReport{Own: own, Conflicting: conflicting}, ownComplete && conflictingComplete
}

func versionFrame(vaultID ids.VaultID, entry artifacts.LineageEntry) (pairing.VaultVersionFrame, bool) {
	none := pairing.VaultVersionFrame{ManifestCanonical: nil, Acceptances: nil}

	if len(entry.Acceptances) > accessrule.MaxParticipants || ids.VaultID(entry.Manifest.VaultID) != vaultID {
		return none, false
	}

	manifest := entry.Manifest.Canonical()
	if len(manifest) == 0 {
		return none, false
	}

	acceptances := make([]pairing.SignedVaultDecision, 0, len(entry.Acceptances))

	for _, decision := range entry.Acceptances {
		signed, complete := signedDecision(decision)
		if !complete {
			return none, false
		}

		acceptances = append(acceptances, signed)
	}

	return pairing.VaultVersionFrame{ManifestCanonical: manifest, Acceptances: acceptances}, true
}

func signedDecision(decision artifacts.SignedVaultDecision) (pairing.SignedVaultDecision, bool) {
	none := pairing.SignedVaultDecision{
		Acceptance:        pairing.SignedArtifact{Canonical: nil, IdentitySignature: nil},
		IdentityPublicKey: nil,
	}

	if decision.Acceptance == nil {
		return none, false
	}

	canonicalBytes := decision.Acceptance.Canonical()
	if len(canonicalBytes) == 0 || len(decision.Acceptance.IdentitySignature) != ed25519.SignatureSize ||
		len(decision.IdentityPublicKey) != ed25519.PublicKeySize {
		return none, false
	}

	return pairing.SignedVaultDecision{
		Acceptance: pairing.SignedArtifact{
			Canonical:         canonicalBytes,
			IdentitySignature: decision.Acceptance.IdentitySignature,
		},
		IdentityPublicKey: decision.IdentityPublicKey,
	}, true
}
