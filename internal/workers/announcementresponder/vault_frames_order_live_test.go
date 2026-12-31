package announcementresponder_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	mathrand "math/rand/v2"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/envelope"
	coreidentity "github.com/vilna-io/vks-core/identity"

	"github.com/vilna-io/vks-signer/internal/app/auditservice"
	"github.com/vilna-io/vks-signer/internal/app/vaultservice"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
	workersannouncementresponder "github.com/vilna-io/vks-signer/internal/workers/announcementresponder"
)

// A hub decides what arrives and in what order. Each run below delivers the
// frames about one vault -- its lineage, the invitations to two versions of
// one depth, a notice that one of them was accepted by all, and two notices
// about the other the node must not believe -- to a member through the
// worker's own dispatch, under the signer process's role, and then checks
// that the node holds one consistent chain, the same one whatever the order.

func framesNow() time.Time { return time.Date(2026, time.September, 6, 10, 0, 0, 0, time.UTC) }

// The frames of one run, by the order they are listed in.
const (
	frameLineage = iota
	frameInvitation
	frameAccepted
	frameSiblingInvitation
	frameSiblingMisKinded
	frameSiblingFabricated
	frameCount
)

// framesHolder is one holder of a vault with real keys.
type framesHolder struct {
	id         uuid.UUID
	private    coreidentity.PrivateKey
	public     coreidentity.PublicKey
	encryption envelope.EncryptionPublicKey
}

func newFramesHolder(t *testing.T) framesHolder {
	t.Helper()

	public, private, err := coreidentity.Generate(rand.Reader)
	require.NoError(t, err)

	encryption, _, err := envelope.GenerateEncryptionKey(rand.Reader)
	require.NoError(t, err)

	return framesHolder{id: uuid.Must(uuid.NewV7()), private: private, public: public, encryption: encryption}
}

func (h framesHolder) participant(seat string) artifacts.Participant {
	return artifacts.Participant{
		SignerID: h.id, Seat: seat, IdentityKeyFingerprint: h.public.Fingerprint(),
		EncryptionKeyFingerprint: h.encryption.Fingerprint(),
	}
}

// framesIdentity is this node: its public identity and the key its audit
// chain is signed with.
type framesIdentity struct{ self framesHolder }

func (i framesIdentity) Metadata(context.Context) (domainsigner.Identity, error) {
	return domainsigner.Identity{
		SignerID: ids.SignerID(i.self.id), PartyName: ids.PartyName(ids.SignerID(i.self.id)),
		IdentityPublicKey: i.self.public, EncryptionPublicKey: i.self.encryption,
		IdentityFingerprint: i.self.public.Fingerprint(), EncryptionFingerprint: i.self.encryption.Fingerprint(),
	}, nil
}

func (i framesIdentity) SignAuditEvent(_ context.Context, value domainsigner.AuditEventCanonical) ([]byte, error) {
	return coreidentity.Sign(i.self.private, canonical.DomainAuditEvent, value)
}

// SignOwnVaultRejection signs this node's own rejection with its identity
// key, as the signer custodian does. The runs here send no stop, so it is
// never called; it completes the node's identity.
func (i framesIdentity) SignOwnVaultRejection(_ context.Context, vaultHash string, at int64) ([]byte, error) {
	rejection, err := artifacts.NewVaultAcceptance(i.self.private, vaultHash, i.self.id,
		artifacts.DecisionRejected, at)
	if err != nil {
		return nil, err
	}

	signed := artifact.Signed{Canonical: rejection.Canonical(), IdentitySignature: rejection.IdentitySignature}

	return signed.Encode(), nil
}

// framesHub records what the node handed to the hub: conflict reports and
// lineage requests.
type framesHub struct {
	mu       sync.Mutex
	reports  []ids.VaultID
	requests []ids.VaultID
}

func (h *framesHub) ReportConflict(vaultID ids.VaultID, _ vault.Conflict) bool {
	h.mu.Lock()
	defer h.mu.Unlock()

	h.reports = append(h.reports, vaultID)

	return true
}

func (h *framesHub) RequestLineage(vaultID ids.VaultID) bool {
	h.mu.Lock()
	defer h.mu.Unlock()

	h.requests = append(h.requests, vaultID)

	return true
}

// handed counts what the node handed to the hub about the vault: conflict
// reports and lineage requests together.
func (h *framesHub) handed(vaultID ids.VaultID) int {
	h.mu.Lock()
	defer h.mu.Unlock()

	return countOf(h.reports, vaultID) + countOf(h.requests, vaultID)
}

func countOf(list []ids.VaultID, vaultID ids.VaultID) int {
	count := 0

	for _, listed := range list {
		if listed == vaultID {
			count++
		}
	}

	return count
}

// framesStore is one database: the table owner that seeds what earlier steps
// of a vault's life stored, the signer process's role the worker runs under,
// and this node. Each lane of a run has a store of its own.
type framesStore struct {
	owner  postgres.Handle
	worker postgres.Handle
	self   framesHolder
}

func newFramesStore(t *testing.T) *framesStore {
	t.Helper()

	database := pgtest.Clone(t)
	owner := postgres.NewHandle(database.Pool(t, pgtest.Owner, 3))

	// One lane's worker runs over this pool: four connections, the most
	// pgtest's bound allows a login role's pool.
	pool := database.Pool(t, pgtest.Worker, 4)

	self := newFramesHolder(t)
	sealed := secret.Sealed{
		KDFVersion: 1, WrappedDEK: []byte{0x01}, DEKNonce: []byte{0x02}, Nonce: []byte{0x03}, Ciphertext: []byte{0x04},
	}

	inserted, err := postgres.NewIdentityRepo(owner).Insert(t.Context(), &domainsigner.Bundle{
		SignerID: ids.SignerID(self.id), PartyName: ids.PartyName(ids.SignerID(self.id)),
		IdentityPublicKey: self.public, EncryptionPublicKey: self.encryption,
		SealedIdentityKey: sealed, SealedEncryptionKey: sealed, CreatedAtUnixMs: framesNow().UnixMilli(),
	})
	require.NoError(t, err)
	require.True(t, inserted)

	return &framesStore{owner: owner, worker: postgres.NewHandle(pool), self: self}
}

// framesLane is one worker over the store with a clock of its own, which
// moves a millisecond each time it is read, and the hub it hands things to.
type framesLane struct {
	store  *framesStore
	worker *workersannouncementresponder.Worker
	hub    *framesHub
}

func (s *framesStore) lane(t *testing.T) *framesLane {
	t.Helper()

	var ticks atomic.Int64

	now := func() time.Time { return framesNow().Add(time.Duration(ticks.Add(1)) * time.Millisecond) }
	hub := &framesHub{}
	identity := framesIdentity{self: s.self}

	auditor := auditservice.NewChain(postgres.NewAuditEventRepo(s.worker), identity)

	rejecter, err := vaultservice.NewOwnRejections(vaultservice.OwnRejectionsParams{
		Manager: postgres.NewManager(s.worker), Store: postgres.NewVaultVersionRepo(s.worker),
		Deadlines: postgres.NewVaultVersionRepo(s.worker),
		Vaults:    postgres.NewVaultRepo(s.worker), Auditor: auditor, Signer: identity, Now: now,
	})
	require.NoError(t, err)

	versions, err := vaultservice.NewVersions(vaultservice.VersionsParams{
		Manager:  postgres.NewManager(s.worker),
		Versions: postgres.NewVaultVersionRepo(s.worker), Records: postgres.NewVaultVersionRepo(s.worker),
		Lineages: postgres.NewVaultVersionRepo(s.worker), Vaults: postgres.NewVaultRepo(s.worker),
		Auditor: auditor, Identity: identity, Reporter: hub, Requester: hub, Rejecter: rejecter, Now: now,
	})
	require.NoError(t, err)

	worker := workersannouncementresponder.New(workersannouncementresponder.Dependencies{
		Versions: versions, Now: now,
	})

	return &framesLane{store: s, worker: worker, hub: hub}
}

// framesVault is one vault this node is a member of -- this node a and
// holders b and c, any two signing -- with every frame of a run about it:
// p1, in which d takes c's seat, and its sibling, in which e takes b's.
type framesVault struct {
	vaultID ids.VaultID
	first   artifacts.VaultManifest
	p1      artifacts.VaultManifest
	sibling artifacts.VaultManifest
	frames  [frameCount]pairing.Control
	roles   map[string]string
}

func (s *framesStore) vault(t *testing.T) *framesVault {
	t.Helper()

	nodeA, holderB, holderC := s.self, newFramesHolder(t), newFramesHolder(t)
	taker, siblingTaker := newFramesHolder(t), newFramesHolder(t)
	now := framesNow()

	first := artifacts.VaultManifest{
		Version: artifacts.VaultManifestVersion, VaultID: uuid.Must(uuid.NewV7()), Change: artifacts.ChangeCreated,
		CreatedAtUnixMs: now.Add(-time.Hour).UnixMilli(), ExpiresAtUnixMs: now.Add(time.Hour).UnixMilli(),
		AccessRule: accessrule.Rule{Threshold: 2},
	}

	holders := []framesHolder{nodeA, holderB, holderC}
	slices.SortFunc(holders, func(x, y framesHolder) int { return bytes.Compare(x.id[:], y.id[:]) })

	for _, holder := range holders {
		first.Participants = append(first.Participants, holder.participant(artifacts.NewSeat(holder.id)))
		first.AccessRule.Optional = append(first.AccessRule.Optional, holder.id)
	}

	first.AccessRule = first.AccessRule.Canonicalize()
	require.NoError(t, first.Validate())

	proposal := framesSuccessor(t, first, now.Add(-time.Minute), holderC.id, taker)
	sibling := framesSuccessor(t, first, now.Add(-2*time.Minute), holderB.id, siblingTaker)

	keys := map[uuid.UUID]framesHolder{
		nodeA.id: nodeA, holderB.id: holderB, holderC.id: holderC, taker.id: taker, siblingTaker.id: siblingTaker,
	}
	accepted := acceptancesOf(t, proposal, keys)

	fabricated := map[uuid.UUID]framesHolder{}
	for _, participant := range sibling.Participants {
		forged := newFramesHolder(t)
		forged.id = participant.SignerID
		fabricated[participant.SignerID] = forged
	}

	vlt := &framesVault{
		vaultID: ids.VaultID(first.VaultID), first: first, p1: proposal, sibling: sibling,
		roles: map[string]string{
			first.Hash(): "first", proposal.Hash(): "p1", sibling.Hash(): "sibling",
			nodeA.id.String(): "a", holderB.id.String(): "b", holderC.id.String(): "c",
			taker.id.String(): "d", siblingTaker.id.String(): "e",
		},
	}

	vlt.frames[frameLineage] = pairing.Control{Class: pairing.ControlVaultLineage, Lineage: &pairing.VaultLineageFrame{
		VaultID: vlt.vaultID, Versions: []pairing.VaultVersionFrame{
			{ManifestCanonical: first.Canonical(), Acceptances: acceptancesOf(t, first, keys)},
			{ManifestCanonical: proposal.Canonical(), Acceptances: accepted},
		},
	}}
	vlt.frames[frameInvitation] = pairing.Control{
		Class: pairing.ControlVaultInvitation, Canonical: proposal.Canonical(),
	}
	vlt.frames[frameAccepted] = noticeOf(proposal, pairing.NoticeOutcomeAcceptedByAll, accepted)
	vlt.frames[frameSiblingInvitation] = pairing.Control{
		Class: pairing.ControlVaultInvitation, Canonical: sibling.Canonical(),
	}
	vlt.frames[frameSiblingMisKinded] = noticeOf(sibling, pairing.NoticeOutcomeRejected,
		[]pairing.SignedVaultDecision{decisionOf(t, keys[holderC.id], sibling, artifacts.DecisionAccepted)})
	vlt.frames[frameSiblingFabricated] = noticeOf(sibling, pairing.NoticeOutcomeAcceptedByAll,
		acceptancesOf(t, sibling, fabricated))

	s.acceptFirst(t, first)

	return vlt
}

// acceptFirst stores the vault with its first version accepted by its
// managers.
func (s *framesStore) acceptFirst(t *testing.T, first artifacts.VaultManifest) {
	t.Helper()

	vaultID := ids.VaultID(first.VaultID)
	vaults := postgres.NewVaultRepo(s.owner)
	decidedAt := framesNow().Add(-time.Minute)

	stored, err := vault.NewVault(vault.Params{
		VaultID: vaultID, Manifest: first, ExpiresAt: time.UnixMilli(first.ExpiresAtUnixMs).UTC(),
	}, decidedAt)
	require.NoError(t, err)

	inserted, err := vaults.Insert(t.Context(), stored)
	require.NoError(t, err)
	require.True(t, inserted)

	decision := []byte("the managers' acceptance of " + first.Hash())
	stored.State = vault.StateAccepted
	stored.DecidedAt = null.From(decidedAt)
	stored.Acceptance = &vault.StoredAcceptance{
		Source: vault.DecisionSourceManager, ArtifactBytes: decision, ArtifactHash: artifact.Hash(decision),
		DecidedAt: decidedAt,
	}

	require.NoError(t, postgres.NewManager(s.owner).Do(t.Context(), func(ctx context.Context) error {
		_, _, lockErr := vaults.GetLockByVaultID(ctx, vaultID)
		if lockErr != nil {
			return lockErr
		}

		affected, updateErr := vaults.UpdateDecision(ctx, stored)
		require.Equal(t, int64(1), affected)

		return updateErr
	}))
}

// framesSuccessor is the next version after previous in which the holder
// gone gives its seat to the holder taking it.
func framesSuccessor(
	t *testing.T, previous artifacts.VaultManifest, created time.Time, gone uuid.UUID, taking framesHolder,
) artifacts.VaultManifest {
	t.Helper()

	next := artifacts.VaultManifest{
		Version: artifacts.VaultManifestVersion, VaultID: previous.VaultID, Sequence: previous.Sequence + 1,
		PreviousVaultHash: previous.Hash(), Change: artifacts.ChangeReplacement,
		AccessRule:      accessrule.Rule{Threshold: 2},
		CreatedAtUnixMs: created.UnixMilli(), ExpiresAtUnixMs: created.Add(time.Hour).UnixMilli(),
	}

	for _, held := range previous.Participants {
		seat, ok := previous.SeatOf(held.SignerID)
		require.True(t, ok)

		holder := held
		if held.SignerID == gone {
			holder = taking.participant("")
		}

		holder.Seat = seat
		next.Participants = append(next.Participants, holder)
	}

	slices.SortFunc(next.Participants, func(x, y artifacts.Participant) int {
		return bytes.Compare(x.SignerID[:], y.SignerID[:])
	})

	for _, participant := range next.Participants {
		next.AccessRule.Optional = append(next.AccessRule.Optional, participant.SignerID)
	}

	require.NoError(t, next.Validate())
	require.NoError(t, artifacts.CheckSuccessor(previous, next))

	return next
}

// acceptancesOf is an acceptance of the version by each participant, signed
// with the key keys holds for it.
func acceptancesOf(
	t *testing.T, version artifacts.VaultManifest, keys map[uuid.UUID]framesHolder,
) []pairing.SignedVaultDecision {
	t.Helper()

	decisions := make([]pairing.SignedVaultDecision, 0, len(version.Participants))
	for _, participant := range version.Participants {
		decisions = append(decisions, decisionOf(t, keys[participant.SignerID], version, artifacts.DecisionAccepted))
	}

	return decisions
}

func decisionOf(
	t *testing.T, holder framesHolder, version artifacts.VaultManifest, decision artifacts.Decision,
) pairing.SignedVaultDecision {
	t.Helper()

	signed, err := artifacts.NewVaultAcceptance(holder.private, version.Hash(), holder.id, decision,
		framesNow().UnixMilli())
	require.NoError(t, err)

	return pairing.SignedVaultDecision{
		Acceptance: pairing.SignedArtifact{
			Canonical: signed.Canonical(), IdentitySignature: signed.IdentitySignature,
		},
		IdentityPublicKey: holder.public,
	}
}

func noticeOf(
	version artifacts.VaultManifest, outcome pairing.NoticeOutcome, decisions []pairing.SignedVaultDecision,
) pairing.Control {
	return pairing.Control{Class: pairing.ControlVaultRevisionNotice, Notice: &pairing.VaultNotice{
		ManifestCanonical: version.Canonical(), Outcome: outcome, Decisions: decisions,
	}}
}

// ── what a run left ──────────────────────────────────────────────────────

// framesVaultTables are the tables that hold what the node knows of a vault,
// each read by its vault_id column.
//
//nolint:gochecknoglobals // a fixed list the snapshot reads.
var framesVaultTables = []string{
	"vaults", "vault_versions", "vault_invitations", "vault_known_participants", "vault_removed_participants",
	"vault_conflicts", "vault_removal_records", "vault_pending_lineages",
	"audit_events",
}

// snapshot is every row the node holds about the vault, in a fixed order.
func (s *framesStore) snapshot(t *testing.T, vaultID ids.VaultID) string {
	t.Helper()

	parts := make([]string, 0, len(framesVaultTables))
	for _, table := range framesVaultTables {
		parts = append(parts, fmt.Sprintf(`'%[1]s', (SELECT coalesce(jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)::text),
			'[]'::jsonb) FROM %[1]s AS t WHERE t.vault_id = $1)`, table))
	}

	query := `SELECT jsonb_build_object(` + strings.Join(parts, `, `) + `)::text`

	var snapshot string

	require.NoError(t, s.owner.Client(t.Context()).QueryRow(t.Context(), query, vaultID.UUID()).Scan(&snapshot))

	return snapshot
}

// status is the stored status of a later version, "" when it is not stored.
func (s *framesStore) status(t *testing.T, vaultHash string) string {
	t.Helper()

	var status string

	err := s.owner.Client(t.Context()).QueryRow(t.Context(),
		`SELECT coalesce((SELECT status FROM vault_versions WHERE vault_hash = $1), '')`, vaultHash).Scan(&status)
	require.NoError(t, err)

	return status
}

// chainState is what a run left of the vault's chain, every hash and signer
// named by its role in the run, so runs over different vaults compare.
type chainState struct {
	Finals        map[uint64]string
	FinalSequence uint64
	ChainLength   int
	Membership    vault.Membership
	Known         []string
	Removed       []string
	Conflicts     int
	Held          int
	SiblingLive   bool
	Events        []string
}

func (s *framesStore) chainState(t *testing.T, vlt *framesVault) chainState {
	t.Helper()

	var memory vault.Memory

	require.NoError(t, postgres.NewManager(s.owner).Do(t.Context(), func(ctx context.Context) error {
		var err error

		memory, err = postgres.NewVaultVersionRepo(s.owner).LoadMemory(ctx, vlt.vaultID)

		return err
	}))

	state := chainState{
		Finals: map[uint64]string{}, FinalSequence: memory.Vault.FinalSequence, ChainLength: len(memory.Chain),
		Membership: memory.Vault.Membership, Conflicts: len(memory.Conflicts), SiblingLive: false,
	}

	for _, version := range memory.Versions {
		if version.Status != vault.VersionStatusFinal {
			continue
		}

		_, repeated := state.Finals[version.Sequence]
		require.False(t, repeated, "two final versions at depth %d", version.Sequence)

		state.Finals[version.Sequence] = vlt.role(version.VaultHash)
	}

	if sibling, ok := storedOnce(memory, vlt.sibling.Hash()); ok {
		state.SiblingLive = sibling.Status != vault.VersionStatusWithdrawn
	}

	for _, known := range memory.Known {
		state.Known = append(state.Known, fmt.Sprintf("%s %s %s",
			vlt.role(known.SignerID.String()), known.Origin, vlt.role(known.SourceVaultHash)))
	}

	for _, removed := range memory.Removed {
		state.Removed = append(state.Removed, fmt.Sprintf("%s by %s",
			vlt.role(removed.SignerID.String()), vlt.role(removed.RemovedByVaultHash)))
	}

	slices.Sort(state.Known)
	slices.Sort(state.Removed)

	var held int

	require.NoError(t, s.owner.Client(t.Context()).QueryRow(t.Context(),
		`SELECT count(*) FROM vault_pending_lineages WHERE vault_id = $1`, vlt.vaultID.UUID()).Scan(&held))

	state.Held = held

	rows, err := s.owner.Client(t.Context()).Query(t.Context(),
		`SELECT event_type, coalesce(event_payload_hash, '') FROM audit_events WHERE vault_id = $1 ORDER BY sequence`,
		vlt.vaultID.UUID())
	require.NoError(t, err)

	defer rows.Close()

	for rows.Next() {
		var kind, payload string
		require.NoError(t, rows.Scan(&kind, &payload))
		state.Events = append(state.Events, kind+" "+vlt.role(payload))
	}

	require.NoError(t, rows.Err())

	return state
}

func (v *framesVault) role(value string) string {
	if role, ok := v.roles[value]; ok {
		return role
	}

	return "unknown " + value
}

func storedOnce(memory vault.Memory, vaultHash string) (vault.Version, bool) {
	var (
		found vault.Version
		count int
	)

	for _, version := range memory.Versions {
		if version.VaultHash == vaultHash {
			found = version
			count++
		}
	}

	return found, count == 1
}

// ── the orders ───────────────────────────────────────────────────────────

// framesLanes is how many lanes the orders are split into, each lane a node
// with a database of its own and each run a vault of its own.
const framesLanes = 8

// frameOrders is every order of the six frames' first deliveries, 720 in
// all, each with a redelivery of every frame placed after its first
// delivery at a position a generator seeded by the order's index chooses.
// Every first-delivery order is run, so every frame meets every other one
// before and after it, and every triple in each of its orders; the
// redeliveries are deterministic, so a failing order is the same one on
// every run.
func frameOrders() [][]int {
	var orders [][]int

	permute(make([]int, 0, frameCount), func(order []int) { orders = append(orders, order) })

	for index, order := range orders {
		generator := mathrand.New(mathrand.NewPCG(0x76_61_75_6c_74, uint64(index)))

		for frame := range frameCount {
			first := slices.Index(order, frame)
			at := first + 1 + generator.IntN(len(order)-first)
			order = slices.Insert(order, at, frame)
		}

		orders[index] = order
	}

	return orders
}

// permute calls each with every order of the frames not yet in prefix,
// in lexicographic order.
func permute(prefix []int, each func([]int)) {
	if len(prefix) == frameCount {
		each(slices.Clone(prefix))

		return
	}

	for frame := range frameCount {
		if !slices.Contains(prefix, frame) {
			permute(append(prefix, frame), each)
		}
	}
}

// framesAnswer is the answer each frame of a run earns, before and after p1
// is final for the node -- once the lineage that carries it accepted by all,
// or the notice that it was, has been delivered: nobody decided anything, so
// no frame is answered with a decision or a stream error. The lineage and
// that notice are applied, and earn nothing. An invitation to p1 the node
// stored before p1 was final waits for the managers on every delivery; one
// first delivered after it is a version the node holds already without an
// invitation, which it will not take as one. The sibling waits for the
// managers until p1 is final, and from then on, stored or not, continues an
// earlier version of the node's chain. The two notices about the sibling prove
// nothing and fail their checks.
func framesAnswer(frame int, finalSeen, storedBeforeFinal bool) string {
	switch {
	case frame == frameInvitation && (!finalSeen || storedBeforeFinal),
		frame == frameSiblingInvitation && !finalSeen:
		return "not_yet:version_undecided"
	case frame == frameInvitation:
		return "refused:check_failed"
	case frame == frameSiblingInvitation:
		return "refused:version_left"
	case frame == frameSiblingMisKinded || frame == frameSiblingFabricated:
		return "refused:check_failed"
	default:
		return "silence"
	}
}

// answerOf names what a frame was answered: silence, or its verdict.
func answerOf(t *testing.T, answer *pairing.SignerFrame) string {
	t.Helper()

	if answer == nil {
		return "silence"
	}

	require.Equal(t, pairing.SignerFrameAnswer, answer.Kind, "a frame was answered with a decision or a stream error")
	require.NotNil(t, answer.Answer)
	require.Nil(t, answer.Answer.Stored)

	return answer.Answer.Verdict.String()
}

// Every order of the frames, each frame delivered twice, leaves the member
// one consistent chain: the version accepted by all final as soon as that
// notice arrives, at most one final version per depth, the chain reaching
// exactly its recorded depth, nothing known or removed that a frame the node
// cannot verify claimed, no fabricated or mis-kinded frame changing
// anything, and the same state whatever the order.
//
// The test holds no database itself: each lane builds a node of its own, so
// no database stays held while the lanes wait to run.
//
//nolint:tparallel // the runs go in parallel lanes inside one subtest, which the comparison after it waits for.
func TestVaultFramesInEveryOrderLeaveOneConsistentChain(t *testing.T) {
	t.Parallel()

	orders := frameOrders()
	require.Len(t, orders, 720)

	states := make([]chainState, len(orders))

	t.Run("orders", func(t *testing.T) {
		for lane := range framesLanes {
			t.Run(fmt.Sprintf("lane %d", lane), func(t *testing.T) {
				t.Parallel()

				runner := newFramesStore(t).lane(t)

				for index := lane; index < len(orders); index += framesLanes {
					states[index] = runner.run(t, orders[index])
				}
			})
		}
	})

	want := chainState{
		Finals: map[uint64]string{1: "p1"}, FinalSequence: 1, ChainLength: 2, Membership: vault.MembershipMember,
		Known:   []string{"a chain p1", "b chain p1", "d chain p1"},
		Removed: []string{"c by p1"}, Conflicts: 0, Held: 0, SiblingLive: false,
		Events: []string{"vault_version_final p1"},
	}

	for index, state := range states {
		require.Equal(t, want, state, "order %v left another state", orders[index])
	}
}

// run delivers the frames in order to a new vault and checks what each
// delivery and the whole run left.
func (l *framesLane) run(t *testing.T, order []int) chainState {
	t.Helper()

	vlt := l.store.vault(t)

	finalSeen := false
	storedBeforeFinal := map[int]bool{}

	for _, frame := range order {
		unbelieved := frame == frameSiblingMisKinded || frame == frameSiblingFabricated

		var before string
		if unbelieved {
			before = l.store.snapshot(t, vlt.vaultID)
		}

		answer, err := l.worker.Announce(t.Context(), vlt.frames[frame], nil)
		require.NoError(t, err, "order %v, frame %d", order, frame)
		require.Equal(t, framesAnswer(frame, finalSeen, storedBeforeFinal[frame]), answerOf(t, answer),
			"order %v, frame %d", order, frame)

		storedBeforeFinal[frame] = storedBeforeFinal[frame] || !finalSeen
		finalSeen = finalSeen || frame == frameLineage || frame == frameAccepted

		if unbelieved {
			require.Equal(t, before, l.store.snapshot(t, vlt.vaultID),
				"order %v: frame %d, which proves nothing, changed the vault", order, frame)
		}

		if frame == frameAccepted {
			require.Equal(t, string(vault.VersionStatusFinal), l.store.status(t, vlt.p1.Hash()),
				"order %v: p1 accepted by all, as the node verified, is not final", order)
		}
	}

	require.Zero(t, l.hub.handed(vlt.vaultID), "order %v reported a conflict or asked for a lineage", order)

	return l.store.chainState(t, vlt)
}
