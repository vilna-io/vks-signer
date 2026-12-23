package announcementresponder_test

import (
	"context"
	"crypto/rand"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gokern/panics"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/identity"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	workersannouncementresponder "github.com/vilna-io/vks-signer/internal/workers/announcementresponder"
)

// The vault plane is what lets the node ask the Hub about its vaults and
// report what it found, through whichever session is attached. Everything
// here runs on a clock the test moves and a link the test reads.

// planeClock is a clock the test moves by hand.
type planeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newPlaneClock() *planeClock {
	return &planeClock{mu: sync.Mutex{}, now: time.Date(2026, time.December, 20, 9, 0, 0, 0, time.UTC)}
}

func (c *planeClock) read() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.now
}

func (c *planeClock) advance(by time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.now = c.now.Add(by)
}

// planeLink records what reached the session's outbound lane, and can be
// made to refuse, as a full lane does.
type planeLink struct {
	mu     sync.Mutex
	frames []pairing.SignerFrame
	full   bool
}

func (l *planeLink) link() workersannouncementresponder.Link {
	return workersannouncementresponder.Link{Send: l.send, Directory: nil}
}

func (l *planeLink) send(frame pairing.SignerFrame) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.full {
		return false
	}

	l.frames = append(l.frames, frame)

	return true
}

func (l *planeLink) setFull(full bool) {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.full = full
}

func (l *planeLink) sent() []pairing.SignerFrame {
	l.mu.Lock()
	defer l.mu.Unlock()

	return append([]pairing.SignerFrame(nil), l.frames...)
}

func (l *planeLink) requested() []ids.VaultID {
	var vaults []ids.VaultID

	for _, frame := range l.sent() {
		if frame.Kind == pairing.SignerFrameVaultLineageRequest {
			vaults = append(vaults, frame.LineageRequest.VaultID)
		}
	}

	return vaults
}

func (l *planeLink) reports() []pairing.VaultConflictReport {
	var reports []pairing.VaultConflictReport

	for _, frame := range l.sent() {
		if frame.Kind == pairing.SignerFrameVaultConflictReport {
			reports = append(reports, *frame.ConflictReport)
		}
	}

	return reports
}

// planeStore is the node's stored conflicts and restored vaults. When hold
// is set, the first read of the restored vaults says so on reading and waits
// on hold, so a test can act while an attachment is still reading.
type planeStore struct {
	restored     []ids.VaultID
	conflicts    []vault.VaultConflict
	restoredErr  error
	conflictsErr error
	reading      chan struct{}
	hold         chan struct{}
	held         atomic.Bool
	// panicking makes every read of the conflicts panic with this value.
	panicking string
}

func (s *planeStore) RestoredVaults(context.Context) ([]ids.VaultID, error) {
	if s.hold != nil && s.held.CompareAndSwap(false, true) {
		close(s.reading)
		<-s.hold
	}

	return s.restored, s.restoredErr
}

func (s *planeStore) Conflicts(context.Context) ([]vault.VaultConflict, error) {
	if s.panicking != "" {
		panic(s.panicking)
	}

	return s.conflicts, s.conflictsErr
}

func newVault() ids.VaultID { return ids.VaultID(uuid.New()) }

// conflictEntry is one version of a vault of two holders with both
// acceptances signed under keys made for this test.
func conflictEntry(t *testing.T, vaultID ids.VaultID, created int64) artifacts.LineageEntry {
	t.Helper()

	holders := []uuid.UUID{uuid.New(), uuid.New()}
	participants := make([]artifacts.Participant, 0, len(holders))
	keys := make([]identity.PrivateKey, 0, len(holders))
	pubs := make([]identity.PublicKey, 0, len(holders))

	for _, holder := range holders {
		pub, priv, err := identity.Generate(rand.Reader)
		require.NoError(t, err)

		keys, pubs = append(keys, priv), append(pubs, pub)
		participants = append(participants, artifacts.Participant{
			SignerID: holder, Seat: "", IdentityKeyFingerprint: pub.Fingerprint(),
			EncryptionKeyFingerprint: pub.Fingerprint(),
		})
	}

	manifest := artifacts.VaultManifest{
		Version: artifacts.VaultManifestVersion1, VaultID: vaultID.UUID(), Sequence: 0, PreviousVaultHash: "",
		Change: "", Participants: participants,
		AccessRule:      accessrule.Rule{Required: nil, Optional: holders, Threshold: 2},
		CreatedAtUnixMs: created, ExpiresAtUnixMs: created + 1000,
	}

	decisions := make([]artifacts.SignedVaultDecision, 0, len(holders))
	for i, holder := range holders {
		acceptance, err := artifacts.NewVaultAcceptance(keys[i], manifest.Hash(), holder,
			artifacts.DecisionAccepted, created+1)
		require.NoError(t, err)

		decisions = append(decisions, artifacts.SignedVaultDecision{Acceptance: acceptance, IdentityPublicKey: pubs[i]})
	}

	return artifacts.LineageEntry{Manifest: manifest, Acceptances: decisions}
}

func newConflict(t *testing.T, vaultID ids.VaultID) vault.Conflict {
	t.Helper()

	own, conflicting := conflictEntry(t, vaultID, 1000), conflictEntry(t, vaultID, 2000)

	return vault.Conflict{
		OwnVaultHash: own.Manifest.Hash(), ConflictingVaultHash: conflicting.Manifest.Hash(),
		Own: own, Conflicting: conflicting, RecordedAt: time.Unix(3, 0),
	}
}

// requireReportCarries asserts that a report is the stored conflict byte for
// byte: the manifests and every signed decision, as the Hub verifies them.
func requireReportCarries(t *testing.T, report pairing.VaultConflictReport, conflict vault.Conflict) {
	t.Helper()

	for _, side := range []struct {
		got  pairing.VaultVersionFrame
		want artifacts.LineageEntry
	}{{report.Own, conflict.Own}, {report.Conflicting, conflict.Conflicting}} {
		require.Equal(t, side.want.Manifest.Canonical(), side.got.ManifestCanonical)
		require.Len(t, side.got.Acceptances, len(side.want.Acceptances))

		for i, decision := range side.got.Acceptances {
			want := side.want.Acceptances[i]
			require.Equal(t, want.Acceptance.Canonical(), decision.Acceptance.Canonical)
			require.Equal(t, want.Acceptance.IdentitySignature, decision.Acceptance.IdentitySignature)
			require.Equal(t, []byte(want.IdentityPublicKey), decision.IdentityPublicKey)
		}
	}
}

// One lineage request per vault per session per interval: the Hub cannot
// make the node ask about one vault faster, a second vault has its own
// interval, and a new session starts with none spent.
func TestLineageRequestsAreRateLimitedPerVaultPerSession(t *testing.T) {
	t.Parallel()

	clock := newPlaneClock()
	plane := workersannouncementresponder.NewVaultPlane(&planeStore{}, clock.read)
	first := &planeLink{}

	attached := plane.Attach(t.Context(), first.link())
	workersannouncementresponder.AwaitAttachPass(attached)
	t.Cleanup(attached.Withdraw)

	vaultA, vaultB := newVault(), newVault()

	require.True(t, plane.RequestLineage(vaultA))
	require.False(t, plane.RequestLineage(vaultA), "a second request at once")

	clock.advance(vault.LineageRequestInterval - time.Second)
	require.False(t, plane.RequestLineage(vaultA), "a request one second short of the interval")
	require.True(t, plane.RequestLineage(vaultB), "another vault has an interval of its own")

	clock.advance(time.Second)
	require.True(t, plane.RequestLineage(vaultA), "a request once the interval has passed")
	require.False(t, plane.RequestLineage(vaultB), "the second vault's interval has not passed")

	require.Equal(t, []ids.VaultID{vaultA, vaultB, vaultA}, first.requested())

	second := &planeLink{}
	reattached := plane.Attach(t.Context(), second.link())
	workersannouncementresponder.AwaitAttachPass(reattached)
	t.Cleanup(reattached.Withdraw)

	require.True(t, plane.RequestLineage(vaultA), "a new session starts with no request spent")
	require.True(t, plane.RequestLineage(vaultB), "a new session starts with no request spent")
	require.Equal(t, []ids.VaultID{vaultA, vaultB}, second.requested())
	require.Len(t, first.sent(), 3, "the withdrawn session received a frame after the next one attached")
}

// A request the session's lane did not take spends nothing: the next one is
// tried at once, because nothing reached the Hub.
func TestARequestTheLaneRefusedSpendsNoInterval(t *testing.T) {
	t.Parallel()

	plane := workersannouncementresponder.NewVaultPlane(&planeStore{}, newPlaneClock().read)
	link := &planeLink{}

	attached := plane.Attach(t.Context(), link.link())
	workersannouncementresponder.AwaitAttachPass(attached)
	t.Cleanup(attached.Withdraw)

	vaultID := newVault()

	link.setFull(true)
	require.False(t, plane.RequestLineage(vaultID))
	require.False(t, plane.ReportConflict(vaultID, newConflict(t, vaultID)))

	link.setFull(false)
	require.True(t, plane.RequestLineage(vaultID))
	require.Equal(t, []ids.VaultID{vaultID}, link.requested())
}

// The memory of requests is bounded however many vault ids the Hub makes the
// node ask about: past the budget a request for a new vault is refused until
// the interval of an earlier one has passed, so neither the memory nor the
// node's own requests grow with what the Hub names.
func TestTheLineageRequestMemoryIsBounded(t *testing.T) {
	t.Parallel()

	clock := newPlaneClock()
	plane := workersannouncementresponder.NewVaultPlane(&planeStore{}, clock.read)
	link := &planeLink{}

	attached := plane.Attach(t.Context(), link.link())
	workersannouncementresponder.AwaitAttachPass(attached)
	t.Cleanup(attached.Withdraw)

	for range workersannouncementresponder.LineageRequestBudget {
		require.True(t, plane.RequestLineage(newVault()))
	}

	require.False(t, plane.RequestLineage(newVault()), "a request past the budget within one interval")
	require.Len(t, link.requested(), workersannouncementresponder.LineageRequestBudget)
	require.Equal(t, workersannouncementresponder.LineageRequestBudget, plane.TrackedLineageRequests())

	clock.advance(vault.LineageRequestInterval)
	require.True(t, plane.RequestLineage(newVault()), "the budget returns once the interval has passed")
	require.Equal(t, 1, plane.TrackedLineageRequests(), "expired requests were kept")
}

// Attaching sends the node's stored conflicts and asks for the lineage of
// every vault restored from a backup, through the session just attached;
// those requests spend the vault's interval like any other.
func TestAttachSendsConflictReportsAndRestoredVaultRequests(t *testing.T) {
	t.Parallel()

	vaultA, vaultB, restoredA, restoredB := newVault(), newVault(), newVault(), newVault()
	conflictA, conflictB := newConflict(t, vaultA), newConflict(t, vaultB)

	store := &planeStore{
		restored: []ids.VaultID{restoredA, restoredB},
		conflicts: []vault.VaultConflict{
			{VaultID: vaultA, Conflict: conflictA}, {VaultID: vaultB, Conflict: conflictB},
		},
	}

	plane := workersannouncementresponder.NewVaultPlane(store, newPlaneClock().read)
	link := &planeLink{}

	attached := plane.Attach(t.Context(), link.link())
	workersannouncementresponder.AwaitAttachPass(attached)
	t.Cleanup(attached.Withdraw)

	reports := link.reports()
	require.Len(t, reports, 2)
	requireReportCarries(t, reports[0], conflictA)
	requireReportCarries(t, reports[1], conflictB)

	require.Equal(t, []ids.VaultID{restoredA, restoredB}, link.requested())
	require.False(t, plane.RequestLineage(restoredA), "the restored vault's request already spent its interval")

	require.True(t, plane.ReportConflict(vaultA, conflictA), "a conflict found later is reported too")
	require.Len(t, link.reports(), 3)

	for range workersannouncementresponder.LineageRequestBudget {
		require.True(t, plane.RequestLineage(newVault()),
			"the node's own requests for its restored vaults spent the budget the Hub's prompting has")
	}
}

// A failed read of one half does not keep the other half from the Hub.
func TestAttachSendsWhatItCouldRead(t *testing.T) {
	t.Parallel()

	vaultID, restored := newVault(), newVault()

	for name, store := range map[string]*planeStore{
		"conflicts unreadable": {restored: []ids.VaultID{restored}, conflictsErr: errors.New("storage down")},
		"restored vaults unreadable": {
			conflicts:   []vault.VaultConflict{{VaultID: vaultID, Conflict: newConflict(t, vaultID)}},
			restoredErr: errors.New("storage down"),
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			plane := workersannouncementresponder.NewVaultPlane(store, newPlaneClock().read)
			link := &planeLink{}

			attached := plane.Attach(t.Context(), link.link())
			t.Cleanup(attached.Withdraw)
			workersannouncementresponder.AwaitAttachPass(attached)

			require.Len(t, link.sent(), 1)
			require.True(t, plane.RequestLineage(newVault()), "the attachment was not published")
		})
	}
}

// A conflict whose stored entries break a rule the contract sets for a
// report is not sent: the Hub could not verify it, and a frame that does not
// encode would end the session at the writer. The rest of the pass goes on.
func TestAnIncompleteConflictIsNotReported(t *testing.T) {
	t.Parallel()

	vaultID := newVault()

	cases := map[string]func(*vault.Conflict){
		"a decision with no acceptance": func(c *vault.Conflict) { c.Conflicting.Acceptances[1].Acceptance = nil },
		"a short signature": func(c *vault.Conflict) {
			c.Own.Acceptances[0].Acceptance.IdentitySignature = c.Own.Acceptances[0].Acceptance.IdentitySignature[:63]
		},
		"a long key": func(c *vault.Conflict) {
			c.Conflicting.Acceptances[0].IdentityPublicKey = append(
				identity.PublicKey(nil), append(c.Conflicting.Acceptances[0].IdentityPublicKey, 0)...)
		},
		"no key": func(c *vault.Conflict) { c.Own.Acceptances[1].IdentityPublicKey = nil },
		"more decisions than participants": func(c *vault.Conflict) {
			for len(c.Own.Acceptances) <= accessrule.MaxParticipants {
				c.Own.Acceptances = append(c.Own.Acceptances, c.Own.Acceptances[0])
			}
		},
		"a version of another vault": func(c *vault.Conflict) { c.Conflicting.Manifest.VaultID = uuid.New() },
	}

	for name, breakIt := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			broken := newConflict(t, vaultID)
			breakIt(&broken)

			whole := newConflict(t, vaultID)
			store := &planeStore{conflicts: []vault.VaultConflict{
				{VaultID: vaultID, Conflict: broken}, {VaultID: vaultID, Conflict: whole},
			}}

			plane := workersannouncementresponder.NewVaultPlane(store, newPlaneClock().read)
			link := &planeLink{}

			attached := plane.Attach(t.Context(), link.link())
			t.Cleanup(attached.Withdraw)
			workersannouncementresponder.AwaitAttachPass(attached)

			reports := link.reports()
			require.Len(t, reports, 1, "the broken conflict was sent, or the whole one was not")
			requireReportCarries(t, reports[0], whole)

			require.False(t, plane.ReportConflict(vaultID, broken))
			require.Len(t, link.reports(), 1)
		})
	}

	plane := workersannouncementresponder.NewVaultPlane(&planeStore{}, newPlaneClock().read)
	link := &planeLink{}

	attached := plane.Attach(t.Context(), link.link())
	t.Cleanup(attached.Withdraw)

	require.False(t, plane.RequestLineage(ids.VaultID{}), "a request for the nil vault")
	require.Empty(t, link.sent())
}

// pacedLink is a session whose writer takes frames only as fast as the test
// reads them: the attach pass waits on it, the workers' path never does.
type pacedLink struct {
	planeLink

	// offered carries every frame the pass waits to hand over, and taken
	// hands it over; neither is buffered, so nothing reaches the writer
	// unless the test takes it.
	offered chan pairing.SignerFrame
	taken   chan struct{}
}

func newPacedLink() *pacedLink {
	return &pacedLink{
		planeLink: planeLink{mu: sync.Mutex{}, frames: nil, full: false},
		offered:   make(chan pairing.SignerFrame), taken: make(chan struct{}),
	}
}

func (l *pacedLink) link() workersannouncementresponder.Link {
	return workersannouncementresponder.Link{Send: l.send, Await: l.await, Directory: nil}
}

func (l *pacedLink) await(ctx context.Context, frame pairing.SignerFrame) bool {
	select {
	case l.offered <- frame:
	case <-ctx.Done():
		return false
	}

	select {
	case <-l.taken:
		return true
	case <-ctx.Done():
		return false
	}
}

// take reads the next frame the pass hands over.
func (l *pacedLink) take(t *testing.T) pairing.SignerFrame {
	t.Helper()

	frame := <-l.offered
	l.taken <- struct{}{}

	return frame
}

func manyRestored(count int) []ids.VaultID {
	restored := make([]ids.VaultID, 0, count)
	for range count {
		restored = append(restored, newVault())
	}

	return restored
}

// The attach pass waits for the writer instead of dropping what the lane
// cannot hold: every recorded conflict and every restored vault reaches the
// Hub, in the store's order, however many there are.
func TestEveryAttachTimeItemIsDelivered(t *testing.T) {
	t.Parallel()

	vaultID := newVault()
	conflicts := []vault.VaultConflict{
		{VaultID: vaultID, Conflict: newConflict(t, vaultID)}, {VaultID: vaultID, Conflict: newConflict(t, vaultID)},
	}
	restored := manyRestored(3 * workersannouncementresponder.LineageRequestBudget)

	plane := workersannouncementresponder.NewVaultPlane(
		&planeStore{restored: restored, conflicts: conflicts}, newPlaneClock().read)
	link := newPacedLink()

	attached := plane.Attach(t.Context(), link.link())
	t.Cleanup(attached.Withdraw)

	for _, recorded := range conflicts {
		frame := link.take(t)
		require.Equal(t, pairing.SignerFrameVaultConflictReport, frame.Kind)
		requireReportCarries(t, *frame.ConflictReport, recorded.Conflict)
	}

	for _, vaultID := range restored {
		frame := link.take(t)
		require.Equal(t, pairing.SignerFrameVaultLineageRequest, frame.Kind)
		require.Equal(t, vaultID, frame.LineageRequest.VaultID)
	}

	workersannouncementresponder.AwaitAttachPass(attached)
	require.Empty(t, link.sent(), "the pass used the workers' path")
}

// While the pass waits for the writer, a worker's request still goes out at
// once, and a vault the pass is about to ask about is not asked about twice.
func TestAWaitingPassNeitherStarvesNorDoublesAWorkersRequest(t *testing.T) {
	t.Parallel()

	first, second := newVault(), newVault()
	plane := workersannouncementresponder.NewVaultPlane(
		&planeStore{restored: []ids.VaultID{first, second}}, newPlaneClock().read)
	link := newPacedLink()

	attached := plane.Attach(t.Context(), link.link())
	t.Cleanup(attached.Withdraw)

	waiting := <-link.offered
	require.Equal(t, first, waiting.LineageRequest.VaultID)

	require.True(t, plane.RequestLineage(newVault()), "a worker waited behind the pass")
	require.False(t, plane.RequestLineage(first), "the vault the pass is sending was asked about twice")
	require.True(t, plane.RequestLineage(second), "a vault the pass has not reached is not yet asked about")

	link.taken <- struct{}{}
	workersannouncementresponder.AwaitAttachPass(attached)

	require.Len(t, link.requested(), 2, "the workers' requests")
	require.False(t, plane.RequestLineage(first), "the request the pass sent did not spend the vault's interval")
}

// A Hub that never reads holds the pass and nothing else, and the pass ends
// with the session or with the attachment.
func TestThePassEndsWithItsSessionOrItsAttachment(t *testing.T) {
	t.Parallel()

	store := func() *planeStore { return &planeStore{restored: manyRestored(4)} }

	t.Run("the session ends", func(t *testing.T) {
		t.Parallel()

		ctx, end := context.WithCancel(t.Context())
		plane := workersannouncementresponder.NewVaultPlane(store(), newPlaneClock().read)
		link := newPacedLink()

		attached := plane.Attach(ctx, link.link())
		link.take(t)
		<-link.offered

		end()
		workersannouncementresponder.AwaitAttachPass(attached)
		attached.Withdraw()
	})

	t.Run("the attachment is withdrawn", func(t *testing.T) {
		t.Parallel()

		plane := workersannouncementresponder.NewVaultPlane(store(), newPlaneClock().read)
		link := newPacedLink()

		attached := plane.Attach(t.Context(), link.link())
		<-link.offered

		attached.Withdraw()
		require.False(t, plane.RequestLineage(newVault()))
	})

	t.Run("the attachment is replaced", func(t *testing.T) {
		t.Parallel()

		plane := workersannouncementresponder.NewVaultPlane(store(), newPlaneClock().read)
		link := newPacedLink()

		earlier := plane.Attach(t.Context(), link.link())
		<-link.offered

		later := plane.Attach(t.Context(), (&planeLink{}).link())
		t.Cleanup(later.Withdraw)

		workersannouncementresponder.AwaitAttachPass(earlier)
		earlier.Withdraw()
	})
}

// A session replaced while its attachment is still reading what to send
// sends none of it: the requests it would make go through a session that is
// no longer the published one.
func TestAnAttachmentReplacedWhileReadingSendsNothing(t *testing.T) {
	t.Parallel()

	store := &planeStore{
		restored: []ids.VaultID{newVault()},
		reading:  make(chan struct{}), hold: make(chan struct{}),
	}
	plane := workersannouncementresponder.NewVaultPlane(store, newPlaneClock().read)

	first, second := &planeLink{}, &planeLink{}

	earlier := plane.Attach(t.Context(), first.link())

	<-store.reading

	later := plane.Attach(t.Context(), second.link())
	t.Cleanup(later.Withdraw)
	workersannouncementresponder.AwaitAttachPass(later)

	close(store.hold)
	earlier.Withdraw()

	require.Empty(t, first.sent(), "a replaced session sent the requests of its attachment")
	require.Len(t, second.requested(), 1)
}

// Nothing reaches a session that is not attached: before the first, after a
// withdrawal, and never the earlier session once a later one attached.
func TestNothingIsSentWithoutAnAttachment(t *testing.T) {
	t.Parallel()

	vaultID := newVault()
	conflict := newConflict(t, vaultID)
	plane := workersannouncementresponder.NewVaultPlane(&planeStore{}, newPlaneClock().read)

	require.False(t, plane.RequestLineage(vaultID), "a request with no session attached")
	require.False(t, plane.ReportConflict(vaultID, conflict), "a report with no session attached")

	first := &planeLink{}
	earlier := plane.Attach(t.Context(), first.link())
	workersannouncementresponder.AwaitAttachPass(earlier)
	earlier.Withdraw()

	require.False(t, plane.RequestLineage(vaultID), "a request after the session withdrew")
	require.False(t, plane.ReportConflict(vaultID, conflict), "a report after the session withdrew")
	require.Empty(t, first.sent())

	second := &planeLink{}
	later := plane.Attach(t.Context(), second.link())
	workersannouncementresponder.AwaitAttachPass(later)

	earlier.Withdraw()
	require.True(t, plane.RequestLineage(vaultID), "a stale withdrawal detached the session that replaced it")

	later.Withdraw()
	later.Withdraw()
	require.False(t, plane.ReportConflict(vaultID, conflict))
	require.Len(t, second.sent(), 1)
	require.Empty(t, first.sent())
}

// Workers ask and report while sessions come and go. This test asserts
// nothing of its own: it exists for the race detector, over the one lock the
// plane holds; the bound on its memory is pinned by
// TestTheLineageRequestMemoryIsBounded.
func TestTheVaultPlaneIsSafeWhileSessionsComeAndGo(t *testing.T) {
	t.Parallel()

	clock := newPlaneClock()
	plane := workersannouncementresponder.NewVaultPlane(&planeStore{}, clock.read)
	vaultID := newVault()
	conflict := newConflict(t, vaultID)

	var group sync.WaitGroup

	for range 4 {
		group.Go(func() {
			for range 200 {
				plane.RequestLineage(newVault())
				plane.RequestLineage(vaultID)
				plane.ReportConflict(vaultID, conflict)
				plane.TrackedLineageRequests()
			}
		})
	}

	group.Go(func() {
		for range 50 {
			link := &planeLink{}
			attached := plane.Attach(t.Context(), link.link())
			clock.advance(vault.LineageRequestInterval)
			attached.Withdraw()
		}
	})

	group.Wait()
}

// The vault revision classes are never answered: a notice, a lineage and
// the node's own decisions each reach the later-version path and nothing
// else.
func TestTheVaultClassesAreLeftUnanswered(t *testing.T) {
	t.Parallel()

	versions := new(fakeVersions)
	versions.handled = vault.HandledAs(vault.HandlingIgnored)
	worker := workersannouncementresponder.New(workersannouncementresponder.Dependencies{Versions: versions})

	vaultID := newVault()

	notice := pairing.VaultNotice{
		ManifestCanonical: []byte("manifest"), Outcome: pairing.NoticeOutcomeUnknown, Decisions: nil,
	}

	for _, control := range []pairing.Control{
		{Class: pairing.ControlVaultRevisionNotice, Notice: &notice},
		{Class: pairing.ControlVaultLineage, Lineage: &pairing.VaultLineageFrame{VaultID: vaultID, Versions: nil}},
		{Class: pairing.ControlOwnDecisions, OwnDecisions: &pairing.OwnDecisionsFrame{
			VaultID: vaultID, Decisions: nil,
		}},
	} {
		answer, err := worker.Announce(t.Context(), control, nil)
		require.NoError(t, err, "class %s", control.Class)
		require.Nil(t, answer, "class %s", control.Class)
	}

	require.Equal(t, []ids.VaultID{vaultID, vaultID}, versions.vaultIDs)
	require.Equal(t, []pairing.VaultNotice{notice}, versions.notices)
	require.Empty(t, versions.invited)
}

// A notice control without its notice is a fault of the frame layer, not of
// the hub: it is an error, and nothing is reached.
func TestANoticeControlWithoutANoticeIsAnError(t *testing.T) {
	t.Parallel()

	versions := new(fakeVersions)
	worker := workersannouncementresponder.New(workersannouncementresponder.Dependencies{Versions: versions})

	answer, err := worker.Announce(t.Context(), pairing.Control{Class: pairing.ControlVaultRevisionNotice}, nil)
	require.Error(t, err)
	require.Nil(t, answer)
	require.Empty(t, versions.notices)
}

// A panic in the attach pass is contained like a strand's own: it reaches
// Failed as a contained panic, and Withdraw still returns.
func TestAPanickingAttachPassIsContained(t *testing.T) {
	t.Parallel()

	plane := workersannouncementresponder.NewVaultPlane(
		&planeStore{panicking: "the conflict read panicked"}, newPlaneClock().read)

	attached := plane.Attach(t.Context(), (&planeLink{}).link())

	failure := <-attached.Failed()
	require.True(t, panics.Is(failure), "the pass's panic was not delivered as a contained panic")
	require.ErrorContains(t, failure, "the conflict read panicked")

	attached.Withdraw()
}
