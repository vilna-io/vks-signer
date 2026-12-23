package announcementresponder

import (
	"context"
	"sync"
	"time"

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
// restored from a backup, whose lineage the node asks for again.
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
type VaultAttachment interface {
	Withdraw()
}

// VaultPlane is how the node asks the Hub about its vaults and reports what it
// found: lineage requests and conflict reports, through whichever session is
// attached. It owns no transport and keeps nothing across sessions but the
// attachment itself; the memory of which vaults a session already asked about
// starts empty with every attachment and goes with its withdrawal.
//
// Sends never wait on the Hub. The session's link refuses a frame its
// outbound lane cannot take at once, and a refused request or report is not
// made: nothing reached the Hub, so nothing is spent.
//
// RequestLineage and ReportConflict are called from worker goroutines while a
// session attaches or withdraws; one lock guards the attachment and its
// memory, and no send happens under it.
type VaultPlane struct {
	store VaultPlaneStore
	now   func() time.Time

	mu      sync.Mutex
	current *vaultAttachment
}

func NewVaultPlane(store VaultPlaneStore, now func() time.Time) *VaultPlane {
	return &VaultPlane{store: store, now: now, mu: sync.Mutex{}, current: nil}
}

// Attach publishes one session, replacing any earlier one, and tells the Hub
// what the node holds that it must hear again on every connect: each
// recorded conflict, and a lineage request for each vault restored from a
// backup. A read that fails costs only its half of that pass; the session is
// published either way, and the next one repeats the pass.
func (p *VaultPlane) Attach(ctx context.Context, link Link) VaultAttachment {
	attached := &vaultAttachment{plane: p, link: link, asked: make(map[ids.VaultID]askedAt)}

	p.mu.Lock()
	p.current = attached
	p.mu.Unlock()

	p.reportRecorded(ctx, attached)
	p.askForRestored(ctx, attached)

	return attached
}

// RequestLineage asks the Hub for one vault's lineage through the attached
// session: false when none is attached, when this session asked about the
// vault less than vault.LineageRequestInterval ago by the plane's clock, when
// the session already asked about lineageRequestBudget other vaults within
// that interval, or when the session's lane did not take the request.
func (p *VaultPlane) RequestLineage(vaultID ids.VaultID) bool {
	attached := p.published()
	if attached == nil {
		return false
	}

	return p.requestThrough(attached, vaultID, askOnPrompt)
}

// ReportConflict reports one recorded conflict of a vault through the
// attached session: false when none is attached, when the conflict is not
// one the contract can carry -- a version of another vault, a missing or
// surplus decision -- or when the session's lane did not take the report.
func (p *VaultPlane) ReportConflict(vaultID ids.VaultID, conflict vault.Conflict) bool {
	attached := p.published()
	if attached == nil {
		return false
	}

	return p.reportThrough(attached, vaultID, conflict)
}

func (p *VaultPlane) published() *vaultAttachment {
	p.mu.Lock()
	defer p.mu.Unlock()

	return p.current
}

func (p *VaultPlane) reportRecorded(ctx context.Context, attached *vaultAttachment) {
	conflicts, err := p.store.Conflicts(ctx)
	if err != nil {
		log.Warn().Ctx(ctx).Err(err).Msg("could not read the recorded vault conflicts, reporting them next session")

		return
	}

	unsent := 0

	for _, recorded := range conflicts {
		if !p.reportThrough(attached, recorded.VaultID, recorded.Conflict) {
			unsent++
		}
	}

	if unsent > 0 {
		log.Warn().Ctx(ctx).Int("unsent", unsent).Int("recorded", len(conflicts)).
			Msg("some recorded vault conflicts were not reported, reporting them next session")
	}
}

func (p *VaultPlane) askForRestored(ctx context.Context, attached *vaultAttachment) {
	restored, err := p.store.RestoredVaults(ctx)
	if err != nil {
		log.Warn().Ctx(ctx).Err(err).Msg("could not read the restored vaults, asking for their lineage next session")

		return
	}

	unsent := 0

	for _, vaultID := range restored {
		if !p.requestThrough(attached, vaultID, askOnAttach) {
			unsent++
		}
	}

	if unsent > 0 {
		log.Warn().Ctx(ctx).Int("unsent", unsent).Int("restored", len(restored)).
			Msg("the lineage of some restored vaults was not requested, asking next session")
	}
}

// requestThrough spends the vault's interval under the lock, sends outside
// it, and gives the interval back if the lane refused the request, so a send
// never holds up the workers asking about other vaults.
func (p *VaultPlane) requestThrough(attached *vaultAttachment, vaultID ids.VaultID, why askReason) bool {
	if vaultID.IsZero() {
		return false
	}

	reservation, reserved := p.reserve(attached, vaultID, why)
	if !reserved {
		return false
	}

	//nolint:exhaustruct_v5 // a tagged union: the kind names the one arm that is set.
	sent := attached.link.Send(pairing.SignerFrame{
		Kind:           pairing.SignerFrameVaultLineageRequest,
		LineageRequest: &pairing.VaultLineageRequest{VaultID: vaultID},
	})
	if !sent {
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

// release gives back a reservation the lane refused, unless a later request
// for the same vault replaced it in the meantime.
func (p *VaultPlane) release(attached *vaultAttachment, vaultID ids.VaultID, reservation askedAt) {
	p.mu.Lock()
	defer p.mu.Unlock()

	held, asked := attached.asked[vaultID]
	if !asked {
		return
	}

	if held.budgeted == reservation.budgeted && held.at.Equal(reservation.at) {
		delete(attached.asked, vaultID)
	}
}

func (p *VaultPlane) reportThrough(attached *vaultAttachment, vaultID ids.VaultID, conflict vault.Conflict) bool {
	report, complete := conflictReport(vaultID, conflict)
	if !complete {
		log.Warn().Str("vault_id", vaultID.String()).
			Msg("a recorded vault conflict cannot be reported whole, not reporting it")

		return false
	}

	if p.published() != attached {
		return false
	}

	//nolint:exhaustruct_v5 // a tagged union: the kind names the one arm that is set.
	return attached.link.Send(pairing.SignerFrame{
		Kind:           pairing.SignerFrameVaultConflictReport,
		ConflictReport: &report,
	})
}

// vaultAttachment is one session's link and the lineage requests made
// through it. asked is guarded by the plane's lock.
type vaultAttachment struct {
	plane *VaultPlane
	link  Link
	asked map[ids.VaultID]askedAt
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

// Withdraw unpublishes this attachment if it is still the published one, and
// forgets its requests either way.
func (a *vaultAttachment) Withdraw() {
	a.plane.mu.Lock()
	defer a.plane.mu.Unlock()

	if a.plane.current == a {
		a.plane.current = nil
	}

	clear(a.asked)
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

	acceptances := make([]pairing.SignedVaultDecision, 0, len(entry.Acceptances))

	for _, decision := range entry.Acceptances {
		if decision.Acceptance == nil {
			return none, false
		}

		acceptances = append(acceptances, pairing.SignedVaultDecision{
			Acceptance: pairing.SignedArtifact{
				Canonical:         decision.Acceptance.Canonical(),
				IdentitySignature: decision.Acceptance.IdentitySignature,
			},
			IdentityPublicKey: decision.IdentityPublicKey,
		})
	}

	return pairing.VaultVersionFrame{ManifestCanonical: entry.Manifest.Canonical(), Acceptances: acceptances}, true
}
