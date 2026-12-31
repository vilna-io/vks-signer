package vaultservice_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/envelope"
	coreidentity "github.com/vilna-io/vks-core/identity"

	"github.com/vilna-io/vks-signer/internal/app/auditservice"
	"github.com/vilna-io/vks-signer/internal/app/vaultservice"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
)

// The chain changes run against a real database under the signer process's
// own role, so every statement they make runs with the privileges it has in
// production, beside the real audit chain. The fixture seeds what earlier
// steps of a vault's life would have stored through the table owner.

// chainHolder is one holder of a vault with real keys, so the acceptances it
// signs verify and a session can resolve it.
type chainHolder struct {
	id         uuid.UUID
	private    coreidentity.PrivateKey
	public     coreidentity.PublicKey
	encryption envelope.EncryptionPublicKey
}

func newChainHolder(t *testing.T) chainHolder {
	t.Helper()

	public, private, err := coreidentity.Generate(rand.Reader)
	require.NoError(t, err)

	encryption, _, err := envelope.GenerateEncryptionKey(rand.Reader)
	require.NoError(t, err)

	return chainHolder{id: uuid.Must(uuid.NewV7()), private: private, public: public, encryption: encryption}
}

// seedChainIdentity stores self as this signer's identity.
func seedChainIdentity(t *testing.T, handle postgres.Handle, self chainHolder) *liveIdentity {
	t.Helper()

	sealed := secret.Sealed{
		KDFVersion: 1, WrappedDEK: []byte{0x01}, DEKNonce: []byte{0x02}, Nonce: []byte{0x03}, Ciphertext: []byte{0x04},
	}

	inserted, err := postgres.NewIdentityRepo(handle).Insert(t.Context(), &domainsigner.Bundle{
		SignerID: self.signerID(), PartyName: ids.PartyName(self.signerID()),
		IdentityPublicKey: self.public, EncryptionPublicKey: self.encryption,
		SealedIdentityKey: sealed, SealedEncryptionKey: sealed, CreatedAtUnixMs: time.Now().UnixMilli(),
	})
	require.NoError(t, err)
	require.True(t, inserted)

	return &liveIdentity{
		metadata: domainsigner.Identity{
			SignerID: self.signerID(), PartyName: ids.PartyName(self.signerID()),
			IdentityPublicKey: self.public, EncryptionPublicKey: self.encryption,
			IdentityFingerprint: self.public.Fingerprint(), EncryptionFingerprint: self.encryption.Fingerprint(),
		},
		private: self.private,
	}
}

func (h chainHolder) signerID() ids.SignerID { return ids.SignerID(h.id) }

func (h chainHolder) participant(seat string) artifacts.Participant {
	return artifacts.Participant{
		SignerID: h.id, Seat: seat, IdentityKeyFingerprint: h.public.Fingerprint(),
		EncryptionKeyFingerprint: h.encryption.Fingerprint(),
	}
}

// chainLive is one throwaway database, this node's identity, the chain
// changes under the signer process's role, and a reporter that records what
// it was handed.
type chainLive struct {
	now        time.Time
	database   *pgtest.Database
	owner      postgres.Handle
	ownerUnit  *postgres.Manager
	worker     postgres.Handle
	workerUnit *postgres.Manager
	identity   *liveIdentity
	self       chainHolder
	holders    map[uuid.UUID]chainHolder
	reporter   *recordingReporter
	requester  *recordingRequester
	auditor    vaultservice.AuditAppender
	reportTo   vaultservice.ConflictReporter
	manager    vaultservice.ChainManager
	vaults     vaultservice.ChainVaults
	service    *vaultservice.Versions
	signer     *recordingSigner
	rejections *vaultservice.OwnRejections
	// rejectionStore wraps the store the node's own rejections read, when
	// set.
	rejectionStore func(vaultservice.RejectionStore) vaultservice.RejectionStore

	// outcome is what the last change a helper below ran did.
	outcome vaultservice.ChainOutcome
}

// chainChange is one change run in a unit of chain changes.
type chainChange func(
	ctx context.Context, unit vaultservice.VaultUnit, m vault.Memory,
) (vaultservice.ChainOutcome, error)

// chainOption changes what newChainLive composes.
type chainOption func(*chainLive)

// withManager wraps the signer process's transaction manager.
func withManager(wrap func(vaultservice.ChainManager) vaultservice.ChainManager) chainOption {
	return func(live *chainLive) { live.manager = wrap(live.manager) }
}

// withVaults wraps the vaults table the signer process uses.
func withVaults(wrap func(vaultservice.ChainVaults) vaultservice.ChainVaults) chainOption {
	return func(live *chainLive) { live.vaults = wrap(live.vaults) }
}

// withRejectionStore wraps the store the node's own rejections read.
func withRejectionStore(wrap func(vaultservice.RejectionStore) vaultservice.RejectionStore) chainOption {
	return func(live *chainLive) { live.rejectionStore = wrap }
}

// withAuditor wraps the real audit chain.
func withAuditor(wrap func(vaultservice.AuditAppender) vaultservice.AuditAppender) chainOption {
	return func(live *chainLive) { live.auditor = wrap(live.auditor) }
}

func newChainLive(t *testing.T, options ...chainOption) *chainLive {
	t.Helper()

	database := pgtest.Clone(t)
	owner := postgres.NewHandle(database.Pool(t, pgtest.Owner, 3))

	worker := postgres.NewHandle(database.Pool(t, pgtest.Worker, 2))
	self := newChainHolder(t)
	identity := seedChainIdentity(t, owner, self)

	live := &chainLive{
		now:      time.Now().UTC().Truncate(time.Millisecond),
		database: database,
		owner:    owner, ownerUnit: postgres.NewManager(owner),
		worker: worker, workerUnit: postgres.NewManager(worker),
		identity: identity, self: self, holders: map[uuid.UUID]chainHolder{self.id: self},
		reporter:  &recordingReporter{},
		requester: &recordingRequester{},
		auditor:   auditservice.NewChain(postgres.NewAuditEventRepo(worker), identity),
	}
	live.reportTo = live.reporter
	live.manager = live.workerUnit
	live.vaults = postgres.NewVaultRepo(worker)

	live.signer = &recordingSigner{self: self}

	for _, option := range options {
		option(live)
	}

	live.compose(t)

	// Registered after the database's own cleanup, so it runs first, while
	// the database is still there.
	t.Cleanup(func() { live.requireEveryInvitationRestsOnAHeldVersion(t) })

	return live
}

// restingNowhere counts the invitations to a later version whose version
// follows a version its vault does not hold: neither the vault row's first
// version nor a version stored for the vault. The managers' reads show every
// invitation with the version it follows, so no unit may leave one.
const restingNowhere = `
SELECT count(*)
FROM vault_invitations AS i
JOIN vault_versions AS w ON w.vault_id = i.vault_id AND w.vault_hash = i.vault_hash
JOIN vaults AS a ON a.vault_id = i.vault_id
WHERE w.previous_vault_hash <> a.vault_hash
  AND NOT EXISTS (
      SELECT 1 FROM vault_versions AS p
      WHERE p.vault_id = i.vault_id AND p.vault_hash = w.previous_vault_hash)`

func (l *chainLive) requireEveryInvitationRestsOnAHeldVersion(t *testing.T) {
	t.Helper()

	var count int

	// The test's own context is done once its cleanups run.
	ctx := context.WithoutCancel(t.Context())
	require.NoError(t, l.owner.Client(ctx).QueryRow(ctx, restingNowhere).Scan(&count))
	require.Zero(t, count, "an invitation follows a version its vault does not hold")
}

// compose builds the signer process's services over the fixture's database,
// as a process does when it starts.
func (l *chainLive) compose(t *testing.T) {
	t.Helper()

	var err error

	var store vaultservice.RejectionStore = postgres.NewVaultVersionRepo(l.worker)
	if l.rejectionStore != nil {
		store = l.rejectionStore(store)
	}

	l.rejections, err = vaultservice.NewOwnRejections(vaultservice.OwnRejectionsParams{
		Manager: l.manager, Store: store,
		Deadlines: postgres.NewVaultVersionRepo(l.worker), Vaults: l.vaults,
		Auditor: l.auditor, Signer: l.signer, Now: func() time.Time { return l.now },
	})
	require.NoError(t, err)

	l.service, err = vaultservice.NewVersions(vaultservice.VersionsParams{
		Manager:  l.manager,
		Versions: postgres.NewVaultVersionRepo(l.worker), Records: postgres.NewVaultVersionRepo(l.worker),
		Lineages: postgres.NewVaultVersionRepo(l.worker),
		Vaults:   l.vaults,
		Auditor:  l.auditor, Identity: l.identity, Reporter: l.reportTo, Requester: l.requester,
		Rejecter: l.rejections,
		Now:      func() time.Time { return l.now },
	})
	require.NoError(t, err)
}

// recordingSigner signs this node's own rejection with its identity key, as
// the signer custodian does, counts what it signed, and runs afterSign, when
// set, once it signed and before the rejection is stored.
type recordingSigner struct {
	mu        sync.Mutex
	self      chainHolder
	signed    []string
	afterSign func(vaultHash string)
}

func (s *recordingSigner) SignOwnVaultRejection(_ context.Context, vaultHash string, at int64) ([]byte, error) {
	rejection, err := artifacts.NewVaultAcceptance(s.self.private, vaultHash, s.self.id,
		artifacts.DecisionRejected, at)
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	s.signed = append(s.signed, vaultHash)
	hook := s.afterSign
	s.mu.Unlock()

	if hook != nil {
		hook(vaultHash)
	}

	signed := artifact.Signed{Canonical: rejection.Canonical(), IdentitySignature: rejection.IdentitySignature}

	return signed.Encode(), nil
}

// calls is how many rejections the signer signed.
func (s *recordingSigner) calls() int {
	s.mu.Lock()
	defer s.mu.Unlock()

	return len(s.signed)
}

// holder makes a new holder the fixture can sign for.
func (l *chainLive) holder(t *testing.T) chainHolder {
	t.Helper()

	made := newChainHolder(t)
	l.holders[made.id] = made

	return made
}

// change runs fn as one unit of chain changes, the only way the signer
// process reaches them, and keeps its outcome.
func (l *chainLive) change(t *testing.T, vaultID ids.VaultID, fn chainChange) error {
	t.Helper()

	outcome, err := vaultservice.RunChain(t.Context(), l.service, vaultID, fn)
	l.outcome = outcome

	return err
}

func (l *chainLive) makeFinal(t *testing.T, entry artifacts.LineageEntry) error {
	t.Helper()

	return l.change(t, ids.VaultID(entry.Manifest.VaultID),
		func(ctx context.Context, unit vaultservice.VaultUnit, m vault.Memory) (vaultservice.ChainOutcome, error) {
			return vaultservice.MakeFinal(ctx, unit, m, entry)
		})
}

func (l *chainLive) recordConflict(t *testing.T, entry artifacts.LineageEntry) error {
	t.Helper()

	return l.change(t, ids.VaultID(entry.Manifest.VaultID),
		func(ctx context.Context, unit vaultservice.VaultUnit, m vault.Memory) (vaultservice.ChainOutcome, error) {
			return vaultservice.RecordConflict(ctx, unit, m, entry)
		})
}

func (l *chainLive) withdraw(t *testing.T, version artifacts.VaultManifest, cause vault.WithdrawalCause) error {
	t.Helper()

	return l.change(t, ids.VaultID(version.VaultID),
		func(ctx context.Context, unit vaultservice.VaultUnit, m vault.Memory) (vaultservice.ChainOutcome, error) {
			return vaultservice.Withdraw(ctx, unit, m, version.Hash(), cause)
		})
}

func (l *chainLive) applyLineage(t *testing.T, entries ...artifacts.LineageEntry) error {
	t.Helper()

	return l.change(t, ids.VaultID(entries[0].Manifest.VaultID),
		func(ctx context.Context, unit vaultservice.VaultUnit, m vault.Memory) (vaultservice.ChainOutcome, error) {
			return vaultservice.ApplyMemberLineage(ctx, unit, m, entries)
		})
}

// changed is the outcome the last change named for each version.
func (l *chainLive) changed() map[string]vault.ChainChange {
	changed := map[string]vault.ChainChange{}
	for _, version := range l.outcome.Changes {
		changed[version.VaultHash] = version.Change
	}

	return changed
}

// ── manifests and entries ────────────────────────────────────────────────

// firstVersion is the created first version held by the holders, each on
// the seat its id names, any two of them signing.
func (l *chainLive) firstVersion(t *testing.T, holders ...chainHolder) artifacts.VaultManifest {
	t.Helper()

	manifest := artifacts.VaultManifest{
		Version: artifacts.VaultManifestVersion2, VaultID: uuid.Must(uuid.NewV7()), Change: artifacts.ChangeCreated,
		CreatedAtUnixMs: l.now.Add(-time.Hour).UnixMilli(), ExpiresAtUnixMs: l.now.Add(time.Hour).UnixMilli(),
	}

	for _, holder := range byID(holders) {
		manifest.Participants = append(manifest.Participants, holder.participant(artifacts.NewSeat(holder.id)))
		manifest.AccessRule.Optional = append(manifest.AccessRule.Optional, holder.id)
	}

	manifest.AccessRule.Threshold = 2
	require.NoError(t, manifest.Validate())

	return manifest
}

// successor is the next version after previous, under its threshold, in
// which each holder named in replace gives its seat to the holder it maps to;
// created moves the version's window, so two successors of one version can
// differ by it alone.
func successor(
	t *testing.T, previous artifacts.VaultManifest, created time.Time, replace map[uuid.UUID]chainHolder,
) artifacts.VaultManifest {
	t.Helper()

	next := artifacts.VaultManifest{
		Version: artifacts.VaultManifestVersion2, VaultID: previous.VaultID, Sequence: previous.Sequence + 1,
		PreviousVaultHash: previous.Hash(), Change: artifacts.ChangeReplacement,
		AccessRule:      accessrule.Rule{Threshold: previous.AccessRule.Threshold},
		CreatedAtUnixMs: created.UnixMilli(), ExpiresAtUnixMs: created.Add(time.Hour).UnixMilli(),
	}

	for _, held := range previous.Participants {
		seat, ok := previous.SeatOf(held.SignerID)
		require.True(t, ok)

		holder := held
		if newcomer, replaced := replace[held.SignerID]; replaced {
			holder = newcomer.participant("")
		}

		holder.Seat = seat
		next.Participants = append(next.Participants, holder)
	}

	slices.SortFunc(next.Participants, func(a, b artifacts.Participant) int {
		return bytes.Compare(a.SignerID[:], b.SignerID[:])
	})

	for _, participant := range next.Participants {
		next.AccessRule.Optional = append(next.AccessRule.Optional, participant.SignerID)
	}

	require.NoError(t, next.Validate())
	require.NoError(t, artifacts.CheckSuccessor(previous, next))

	return next
}

// entry is the version with an acceptance signed by each of its participants.
func (l *chainLive) entry(t *testing.T, manifest artifacts.VaultManifest) artifacts.LineageEntry {
	t.Helper()

	entry := artifacts.LineageEntry{Manifest: manifest, Acceptances: nil}

	for _, participant := range manifest.Participants {
		holder, ok := l.holders[participant.SignerID]
		require.True(t, ok, "the fixture cannot sign for a holder it did not make")

		acceptance, err := artifacts.NewVaultAcceptance(holder.private, manifest.Hash(), holder.id,
			artifacts.DecisionAccepted, l.now.UnixMilli())
		require.NoError(t, err)

		entry.Acceptances = append(entry.Acceptances, artifacts.SignedVaultDecision{
			Acceptance: acceptance, IdentityPublicKey: holder.public,
		})
	}

	require.NoError(t, entry.VerifyAcceptances())

	return entry
}

// hashOf is a sha256-shaped hash of a label.
func hashOf(label string) string { return artifact.Hash([]byte(label)) }

func byID(holders []chainHolder) []chainHolder {
	sorted := slices.Clone(holders)
	slices.SortFunc(sorted, func(a, b chainHolder) int { return bytes.Compare(a.id[:], b.id[:]) })

	return sorted
}

// ── seeding ──────────────────────────────────────────────────────────────

// acceptedVault stores a vault whose first version its managers accepted.
func (l *chainLive) acceptedVault(t *testing.T, first artifacts.VaultManifest) ids.VaultID {
	t.Helper()

	return l.decidedVault(t, first, vault.StateAccepted)
}

// decidedVault stores a vault invited to first and, unless state is invited,
// decided by its managers into state.
func (l *chainLive) decidedVault(t *testing.T, first artifacts.VaultManifest, state vault.State) ids.VaultID {
	t.Helper()

	vaultID := ids.VaultID(first.VaultID)
	vaults := postgres.NewVaultRepo(l.owner)

	stored, err := vault.NewVault(vault.Params{
		VaultID: vaultID, Manifest: first, ExpiresAt: time.UnixMilli(first.ExpiresAtUnixMs).UTC(),
	}, l.now.Add(-time.Minute))
	require.NoError(t, err)

	inserted, err := vaults.Insert(t.Context(), stored)
	require.NoError(t, err)
	require.True(t, inserted)

	if state == vault.StateInvited {
		return vaultID
	}

	decision := []byte("the managers' decision on " + first.Hash())
	stored.State = state
	stored.DecidedAt = null.From(l.now.Add(-time.Minute))
	stored.Acceptance = &vault.StoredAcceptance{
		Source: vault.DecisionSourceManager, ArtifactBytes: decision,
		ArtifactHash: artifact.Hash(decision), DecidedAt: l.now.Add(-time.Minute),
	}

	l.seed(t, vaultID, func(ctx context.Context) error {
		affected, updateErr := vaults.UpdateDecision(ctx, stored)
		require.Equal(t, int64(1), affected)

		return updateErr
	})

	return vaultID
}

// joiningVault stores the row of a vault this node joins through a later
// version, holding root as its first version with every participant's
// acceptance, as a verified lineage brings it.
func (l *chainLive) joiningVault(t *testing.T, root artifacts.VaultManifest) ids.VaultID {
	t.Helper()

	vaultID := ids.VaultID(root.VaultID)
	receivedAt := l.now.Add(-time.Minute)
	rootEntry := l.entry(t, root)

	require.NoError(t, l.ownerUnit.Do(t.Context(), func(ctx context.Context) error {
		inserted, err := postgres.NewVaultRepo(l.owner).InsertJoining(ctx, &vault.Vault{
			VaultID:    vaultID,
			State:      vault.StateJoining,
			VaultHash:  root.Hash(),
			Manifest:   root,
			ReceivedAt: receivedAt,
			ExpiresAt:  time.UnixMilli(root.ExpiresAtUnixMs).UTC(),
			CreatedAt:  receivedAt,
			UpdatedAt:  receivedAt,
			Membership: vault.MembershipMember,
			RootEntry:  &rootEntry,
		})
		require.True(t, inserted)

		return err
	}))

	return vaultID
}

// seed runs fn in one owner unit after the vault lock.
func (l *chainLive) seed(t *testing.T, vaultID ids.VaultID, fn func(ctx context.Context) error) {
	t.Helper()

	require.NoError(t, l.ownerUnit.Do(t.Context(), func(ctx context.Context) error {
		_, _, err := postgres.NewVaultRepo(l.owner).GetLockByVaultID(ctx, vaultID)
		if err != nil {
			return err
		}

		return fn(ctx)
	}))
}

// stored is a later version stored in a status, as the signer process stores
// one it received.
func (l *chainLive) stored(t *testing.T, manifest artifacts.VaultManifest, status vault.VersionStatus) vault.Version {
	t.Helper()

	version := l.storedValue(manifest)
	version.Status = status

	if status == vault.VersionStatusWithdrawn {
		version.WithdrawalCause = null.From(vault.WithdrawalCauseRejected)
	}

	l.seed(t, version.VaultID, func(ctx context.Context) error {
		return postgres.NewVaultVersionRepo(l.owner).InsertVersion(ctx, version)
	})

	return version
}

// storedValue is a later version as the signer process stores one it
// received, pending.
func (l *chainLive) storedValue(manifest artifacts.VaultManifest) vault.Version {
	return vault.Version{
		VaultID: ids.VaultID(manifest.VaultID), VaultHash: manifest.Hash(), Sequence: manifest.Sequence,
		PreviousVaultHash: manifest.PreviousVaultHash, Manifest: manifest, Status: vault.VersionStatusPending,
		ExpiresAt:  time.UnixMilli(manifest.ExpiresAtUnixMs).UTC(),
		ReceivedAt: l.now.Add(-time.Minute), StatusAt: l.now.Add(-time.Minute),
	}
}

// invited stores a later version pending with its invitation.
func (l *chainLive) invited(t *testing.T, manifest artifacts.VaultManifest) vault.Invitation {
	t.Helper()

	version := l.stored(t, manifest, vault.VersionStatusPending)
	invitation := vault.Invitation{
		InvitationID: ids.NewInvitationID(), VaultID: version.VaultID, VaultHash: version.VaultHash,
		Kind: vault.InvitationKindReplacement, State: vault.InvitationStatePending,
		ExpiresAt: version.ExpiresAt, ReceivedAt: version.ReceivedAt,
		CreatedAt: version.ReceivedAt, UpdatedAt: version.ReceivedAt,
	}

	l.seed(t, version.VaultID, func(ctx context.Context) error {
		return postgres.NewVaultVersionRepo(l.owner).InsertInvitation(ctx, invitation)
	})

	return invitation
}

// managersAccept records the managers' acceptance on an invitation.
func (l *chainLive) managersAccept(t *testing.T, invitation vault.Invitation) {
	t.Helper()

	decision := []byte("the managers' acceptance of " + invitation.VaultHash)
	invitation.State = vault.InvitationStateAccepted
	invitation.Manager = &vault.StoredAcceptance{
		Source: vault.DecisionSourceManager, ArtifactBytes: decision, ArtifactHash: artifact.Hash(decision),
		DecidedAt: l.now.Add(-time.Minute),
	}
	invitation.UpdatedAt = l.now.Add(-time.Minute)

	l.seed(t, invitation.VaultID, func(ctx context.Context) error {
		affected, err := postgres.NewVaultVersionRepo(l.owner).SetManagerDecision(ctx, invitation)
		require.Equal(t, int64(1), affected)

		return err
	})
}

// nodeRejects records the node's own rejection on an invitation and
// withdraws its version for it, as the node's own rejection does.
func (l *chainLive) nodeRejects(t *testing.T, invitation vault.Invitation) {
	t.Helper()

	rejection := []byte("the node's rejection of " + invitation.VaultHash)
	invitation.NodeRejection = &vault.StoredAcceptance{
		Source: "", ArtifactBytes: rejection, ArtifactHash: artifact.Hash(rejection),
		DecidedAt: l.now.Add(-time.Minute),
	}
	invitation.UpdatedAt = l.now.Add(-time.Minute)

	l.seed(t, invitation.VaultID, func(ctx context.Context) error {
		versions := postgres.NewVaultVersionRepo(l.owner)

		affected, err := versions.SetNodeRejection(ctx, invitation)
		require.Equal(t, int64(1), affected)

		if err != nil {
			return err
		}

		affected, err = versions.SetVersionStatus(
			ctx,
			invitation.VaultID,
			invitation.VaultHash,
			vault.VersionStatusWithdrawn,
			null.From(vault.WithdrawalCauseOwnRejection),
			nil,
			l.now.Add(-time.Minute),
		)
		require.Equal(t, int64(1), affected)

		return err
	})
}

// ── reading back ─────────────────────────────────────────────────────────

func (l *chainLive) vault(t *testing.T, vaultID ids.VaultID) *vault.Vault {
	t.Helper()

	stored, found, err := postgres.NewVaultRepo(l.owner).GetByVaultID(t.Context(), vaultID)
	require.NoError(t, err)
	require.True(t, found)

	return stored
}

func (l *chainLive) memory(t *testing.T, vaultID ids.VaultID) vault.Memory {
	t.Helper()

	var memory vault.Memory

	require.NoError(t, l.ownerUnit.Do(t.Context(), func(ctx context.Context) error {
		var err error

		memory, err = postgres.NewVaultVersionRepo(l.owner).LoadMemory(ctx, vaultID)

		return err
	}))

	return memory
}

// status is the stored status of a version, "" when it is not stored.
func (l *chainLive) status(t *testing.T, vaultHash string) vault.VersionStatus {
	t.Helper()

	version, found, err := postgres.NewVaultVersionRepo(l.owner).VersionByHash(t.Context(), vaultHash)
	require.NoError(t, err)

	if !found || version.Sequence == 0 {
		return ""
	}

	return version.Status
}

// finals is the hash of every final version of the vault, by depth.
func (l *chainLive) finals(t *testing.T, vaultID ids.VaultID) map[uint64]string {
	t.Helper()

	finals := map[uint64]string{}

	for _, version := range l.memory(t, vaultID).Versions {
		if version.Status == vault.VersionStatusFinal {
			_, repeated := finals[version.Sequence]
			require.False(t, repeated, "two final versions at depth %d", version.Sequence)
			finals[version.Sequence] = version.VaultHash
		}
	}

	return finals
}

func removedIDs(memory vault.Memory) []ids.SignerID {
	removed := make([]ids.SignerID, 0, len(memory.Removed))
	for _, participant := range memory.Removed {
		removed = append(removed, participant.SignerID)
	}

	slices.SortFunc(removed, func(a, b ids.SignerID) int {
		left, right := a.UUID(), b.UUID()

		return bytes.Compare(left[:], right[:])
	})

	return removed
}

func signerIDs(holders ...chainHolder) []ids.SignerID {
	sorted := byID(holders)
	signers := make([]ids.SignerID, 0, len(sorted))

	for _, holder := range sorted {
		signers = append(signers, holder.signerID())
	}

	return signers
}

// chainKnown is every participant known from the chain, by the version that
// made it known.
func chainKnown(memory vault.Memory) map[string][]ids.SignerID {
	known := map[string][]ids.SignerID{}

	for _, participant := range memory.Known {
		if participant.Origin == vault.KnownOriginChain {
			known[participant.SourceVaultHash] = append(known[participant.SourceVaultHash], participant.SignerID)
		}
	}

	for hash := range known {
		slices.SortFunc(known[hash], func(a, b ids.SignerID) int {
			left, right := a.UUID(), b.UUID()

			return bytes.Compare(left[:], right[:])
		})
	}

	return known
}

// events is the audit chain, oldest first: each event's type and payload.
func (l *chainLive) events(t *testing.T) []string {
	t.Helper()

	rows, err := l.owner.Client(t.Context()).Query(t.Context(),
		`SELECT event_type || ' ' || coalesce(event_payload_hash, '') || ' ' || coalesce(vault_id::text, '-')
		   FROM audit_events ORDER BY sequence`)
	require.NoError(t, err)

	defer rows.Close()

	var events []string

	for rows.Next() {
		var event string
		require.NoError(t, rows.Scan(&event))
		events = append(events, event)
	}

	require.NoError(t, rows.Err())

	return events
}

func event(kind audit.EventType, payload string, vaultID ids.VaultID) string {
	subject := "-"
	if !vaultID.IsZero() {
		subject = vaultID.String()
	}

	return string(kind) + " " + payload + " " + subject
}

// snapshot is every row a chain change can touch, in a fixed order: two equal
// snapshots mean nothing changed.
func (l *chainLive) snapshot(t *testing.T) map[string]string {
	t.Helper()

	tables := []string{
		"vaults", "vault_versions", "vault_invitations", "vault_known_participants",
		"vault_removed_participants", "vault_conflicts", "vault_removal_records",
		"vault_pending_lineages", "audit_events",
	}

	snapshot := make(map[string]string, len(tables))

	for _, table := range tables {
		var rows string

		require.NoError(t, l.owner.Client(t.Context()).QueryRow(t.Context(),
			`SELECT coalesce(jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)::text), '[]'::jsonb)::text FROM `+table+` AS t`,
		).Scan(&rows))

		snapshot[table] = rows
	}

	return snapshot
}

// recordingReporter records every conflict it is handed, and runs a check at
// each call so a test can look at storage while the report is made.
type recordingReporter struct {
	mu      sync.Mutex
	reports []vault.VaultConflict
	onCall  func(vaultID ids.VaultID, c vault.Conflict)
}

func (r *recordingReporter) ReportConflict(vaultID ids.VaultID, conflict vault.Conflict) bool {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.onCall != nil {
		r.onCall(vaultID, conflict)
	}

	r.reports = append(r.reports, vault.VaultConflict{VaultID: vaultID, Conflict: conflict})

	return true
}

func (r *recordingReporter) calls() []vault.VaultConflict {
	r.mu.Lock()
	defer r.mu.Unlock()

	return slices.Clone(r.reports)
}

// recordingRequester records every vault whose lineage it was asked for.
type recordingRequester struct {
	mu    sync.Mutex
	asked []ids.VaultID
}

func (r *recordingRequester) RequestLineage(vaultID ids.VaultID) bool {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.asked = append(r.asked, vaultID)

	return true
}

func (r *recordingRequester) calls() []ids.VaultID {
	r.mu.Lock()
	defer r.mu.Unlock()

	return slices.Clone(r.asked)
}
