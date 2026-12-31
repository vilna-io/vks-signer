package postgres_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/identity"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
)

// versionStore is a migrated database with the repositories of both runtime
// roles: every statement runs under the role that runs it in production. The
// signer process (worker) stores versions, invitations and the node's own
// rejections and evicts; the API records the managers' decisions,
// revocations and removal records.
type versionStore struct {
	testDB *testDatabase
	owner  *pgx.Conn

	worker      postgres.Handle
	workerUnit  *postgres.Manager
	versions    *postgres.VaultVersionRepo
	vaults      *postgres.VaultRepo
	api         postgres.Handle
	apiUnit     *postgres.Manager
	apiVersions *postgres.VaultVersionRepo
	apiVaults   *postgres.VaultRepo

	now time.Time
}

func newVersionStore(t *testing.T, testDB *testDatabase) *versionStore {
	t.Helper()

	worker := postgres.NewHandle(connectAsRole(t, testDB, signerRole))
	api := postgres.NewHandle(connectAsRole(t, testDB, apiRole))

	return &versionStore{
		testDB: testDB, owner: testDB.owner,
		worker: worker, workerUnit: postgres.NewManager(worker),
		versions: postgres.NewVaultVersionRepo(worker), vaults: postgres.NewVaultRepo(worker),
		api: api, apiUnit: postgres.NewManager(api),
		apiVersions: postgres.NewVaultVersionRepo(api), apiVaults: postgres.NewVaultRepo(api),
		now: time.Date(2026, time.December, 23, 12, 0, 0, 0, time.UTC),
	}
}

// asWorker runs fn in one signer-process unit after locking the vault, as
// every write of the signer process does.
func (s *versionStore) asWorker(t *testing.T, vaultID ids.VaultID, fn func(ctx context.Context) error) {
	t.Helper()

	require.NoError(t, s.workerUnit.Do(t.Context(), func(ctx context.Context) error {
		_, _, err := s.vaults.GetLockByVaultID(ctx, vaultID)
		if err != nil {
			return err
		}

		return fn(ctx)
	}))
}

// asAPI runs fn in one API unit after locking the vault.
func (s *versionStore) asAPI(t *testing.T, vaultID ids.VaultID, fn func(ctx context.Context) error) {
	t.Helper()

	require.NoError(t, s.apiUnit.Do(t.Context(), func(ctx context.Context) error {
		_, _, err := s.apiVaults.GetLockByVaultID(ctx, vaultID)
		if err != nil {
			return err
		}

		return fn(ctx)
	}))
}

// read runs fn in one consistent read of the API.
func (s *versionStore) read(t *testing.T, fn func(ctx context.Context) error) {
	t.Helper()

	require.NoError(t, s.apiUnit.DoConsistentRead(t.Context(), fn))
}

// invitedVault stores a first-version invitation as the signer process does.
func (s *versionStore) invitedVault(t *testing.T) *vault.Vault {
	t.Helper()

	value := repositoryTestVault(uuid.Must(uuid.NewV7()))
	inserted, err := s.vaults.Insert(t.Context(), value)
	require.NoError(t, err)
	require.True(t, inserted)

	return value
}

// acceptedVault is a vault whose first version its managers accepted through
// the API: the node's chain is its first version.
func (s *versionStore) acceptedVault(t *testing.T) *vault.Vault {
	t.Helper()

	value := s.invitedVault(t)
	value.State = vault.StateAccepted
	value.DecidedAt = null.From(s.now)
	value.Acceptance = &vault.StoredAcceptance{
		Source: vault.DecisionSourceManager, ArtifactBytes: []byte("manager acceptance"),
		ArtifactHash: hashOf("manager acceptance " + value.VaultHash), DecidedAt: s.now,
	}
	value.UpdatedAt = s.now

	s.asAPI(t, value.VaultID, func(ctx context.Context) error {
		affected, err := s.apiVaults.UpdateDecision(ctx, value)
		require.Equal(t, int64(1), affected)

		return err
	})

	return s.reload(t, value.VaultID)
}

// joiningVault is a vault this node joins through a later version, created at
// the given instant with a first version whose acceptances it does not hold.
func (s *versionStore) joiningVault(t *testing.T, createdAt time.Time) *vault.Vault {
	t.Helper()

	value := joiningValue(createdAt)

	require.NoError(t, s.workerUnit.Do(t.Context(), func(ctx context.Context) error {
		inserted, err := s.vaults.InsertJoining(ctx, value)
		require.True(t, inserted)

		return err
	}))

	return s.reload(t, value.VaultID)
}

// joiningVaultOn is the row of a vault this node joins, holding root, a
// verified lineage's first entry, as its first version.
func (s *versionStore) joiningVaultOn(t *testing.T, root artifacts.LineageEntry) *vault.Vault {
	t.Helper()

	require.NoError(t, s.workerUnit.Do(t.Context(), func(ctx context.Context) error {
		inserted, err := s.vaults.InsertJoining(ctx, vault.NewJoining(root, s.now))
		require.True(t, inserted)

		return err
	}))

	return s.reload(t, ids.VaultID(root.Manifest.VaultID))
}

// joiningValue is the row of a vault this node joins, not stored yet.
func joiningValue(createdAt time.Time) *vault.Vault {
	vaultID := uuid.Must(uuid.NewV7())
	root := repositoryTestVaultManifest(vaultID)

	return &vault.Vault{
		VaultID: ids.VaultID(vaultID), State: vault.StateJoining, VaultHash: root.Hash(), Manifest: root,
		ReceivedAt: createdAt, ExpiresAt: createdAt.Add(time.Hour), CreatedAt: createdAt, UpdatedAt: createdAt,
		Membership: vault.MembershipMember,
	}
}

func (s *versionStore) reload(t *testing.T, vaultID ids.VaultID) *vault.Vault {
	t.Helper()

	stored, found, err := s.vaults.GetByVaultID(t.Context(), vaultID)
	require.NoError(t, err)
	require.True(t, found)

	return stored
}

func hashOf(label string) string {
	digest := sha256.Sum256([]byte(label))

	return "sha256:" + hex.EncodeToString(digest[:])
}

func fixedBytes(value byte, n int) []byte {
	return bytes.Repeat([]byte{value}, n)
}

func errorsAsPg(err error) (*pgconn.PgError, bool) {
	return errors.AsType[*pgconn.PgError](err)
}

// laterManifest is a later version of the vault. Its single participant is
// fresh, so every call is a version of its own with its own hash.
func laterManifest(vaultID ids.VaultID, sequence uint64, previous string, created time.Time) artifacts.VaultManifest {
	signer := uuid.Must(uuid.NewV7())

	return artifacts.VaultManifest{
		Version: artifacts.VaultManifestVersion2, VaultID: vaultID.UUID(), Sequence: sequence,
		PreviousVaultHash: previous, Change: artifacts.ChangeReplacement,
		Participants: []artifacts.Participant{{
			SignerID: signer, Seat: "seat-1", IdentityKeyFingerprint: repositoryTestFingerprint(signer),
			EncryptionKeyFingerprint: identity.Fingerprint(hashOf("encryption " + signer.String())),
		}},
		AccessRule:      accessrule.Rule{Required: []uuid.UUID{signer}, Optional: nil, Threshold: 0},
		CreatedAtUnixMs: created.UnixMilli(), ExpiresAtUnixMs: created.Add(time.Hour).UnixMilli(),
	}
}

// versionOf builds the stored form of a later version in a status, with what
// that status carries.
func versionOf(manifest artifacts.VaultManifest, status vault.VersionStatus, receivedAt time.Time) vault.Version {
	version := vault.Version{
		VaultID: ids.VaultID(manifest.VaultID), VaultHash: manifest.Hash(), Sequence: manifest.Sequence,
		PreviousVaultHash: manifest.PreviousVaultHash, Manifest: manifest, Status: status,
		ExpiresAt: time.UnixMilli(manifest.ExpiresAtUnixMs).UTC(), ReceivedAt: receivedAt, StatusAt: receivedAt,
	}

	if status == vault.VersionStatusFinal {
		version.Entry = &artifacts.LineageEntry{Manifest: manifest, Acceptances: nil}
	}

	if status == vault.VersionStatusWithdrawn {
		version.WithdrawalCause = null.From(vault.WithdrawalCauseRejected)
	}

	return version
}

func invitationOf(version vault.Version) vault.Invitation {
	return vault.Invitation{
		InvitationID: ids.NewInvitationID(), VaultID: version.VaultID, VaultHash: version.VaultHash,
		Kind: vault.InvitationKindReplacement, State: vault.InvitationStatePending,
		ExpiresAt: version.ExpiresAt, ReceivedAt: version.ReceivedAt,
		CreatedAt: version.ReceivedAt, UpdatedAt: version.ReceivedAt,
	}
}

// stored is one later version the test stored, with its invitation.
type stored struct {
	version    vault.Version
	invitation vault.Invitation
}

// proposal stores a later version in a status and its invitation, received
// at receivedAt, as the signer process does after making room for it.
func (s *versionStore) proposal(
	t *testing.T,
	vaultID ids.VaultID,
	previous string,
	sequence uint64,
	status vault.VersionStatus,
	receivedAt time.Time,
) stored {
	t.Helper()

	version := versionOf(laterManifest(vaultID, sequence, previous, receivedAt), status, receivedAt)
	invitation := invitationOf(version)

	s.asWorker(t, vaultID, func(ctx context.Context) error {
		err := s.versions.InsertVersion(ctx, version)
		if err != nil {
			return err
		}

		return s.versions.InsertInvitation(ctx, invitation)
	})

	return stored{version: version, invitation: invitation}
}

// admitted stores an undecided version on previous the way the signer
// process admits one: room first, then the version and its invitation.
func (s *versionStore) admitted(
	t *testing.T,
	vaultID ids.VaultID,
	previous string,
	status vault.VersionStatus,
	receivedAt time.Time,
) stored {
	t.Helper()

	version := versionOf(laterManifest(vaultID, 1, previous, receivedAt), status, receivedAt)
	invitation := invitationOf(version)

	s.asWorker(t, vaultID, func(ctx context.Context) error {
		room, err := s.versions.MakeRoomOnPredecessor(ctx, vaultID, previous)
		require.True(t, room, "the bound never refuses a new version")

		if err != nil {
			return err
		}

		err = s.versions.InsertVersion(ctx, version)
		if err != nil {
			return err
		}

		return s.versions.InsertInvitation(ctx, invitation)
	})

	return stored{version: version, invitation: invitation}
}

// managerDecides records the managers' decision through the API.
func (s *versionStore) managerDecides(t *testing.T, row stored, state vault.InvitationState) vault.Invitation {
	t.Helper()

	invitation := row.invitation
	invitation.State = state
	invitation.Manager = &vault.StoredAcceptance{
		Source: vault.DecisionSourceManager, ArtifactBytes: []byte("manager " + string(state)),
		ArtifactHash: hashOf("manager " + row.version.VaultHash), DecidedAt: s.now,
	}
	invitation.UpdatedAt = s.now

	s.asAPI(t, row.version.VaultID, func(ctx context.Context) error {
		affected, err := s.apiVersions.SetManagerDecision(ctx, invitation)
		require.Equal(t, int64(1), affected)

		return err
	})

	return invitation
}

// nodeRejects records the node's own rejection at rejectedAt.
func (s *versionStore) nodeRejects(t *testing.T, row stored, rejectedAt time.Time) {
	t.Helper()

	invitation := rejectionOf(row, rejectedAt)

	s.asWorker(t, row.version.VaultID, func(ctx context.Context) error {
		affected, err := s.versions.SetNodeRejection(ctx, invitation)
		require.Equal(t, int64(1), affected)

		return err
	})
}

// rejectionOf is the invitation of row carrying the node's own rejection.
func rejectionOf(row stored, rejectedAt time.Time) vault.Invitation {
	invitation := row.invitation
	invitation.NodeRejection = &vault.StoredAcceptance{
		Source: "", ArtifactBytes: []byte("node rejection"),
		ArtifactHash: hashOf("node rejection " + row.version.VaultHash), DecidedAt: rejectedAt,
	}
	invitation.UpdatedAt = rejectedAt

	return invitation
}

// heldUnit runs fn in a unit on handle, in a goroutine of its own, and keeps
// the unit open, with every lock fn took, until release is called. A cleanup
// releases it too, so a test that fails before releasing does not leave the
// goroutine blocked. done receives the unit's result.
func heldUnit(
	t *testing.T,
	handle postgres.Handle,
	fn func(ctx context.Context) error,
) (func(), <-chan error) {
	t.Helper()

	ready := make(chan struct{})
	hold := make(chan struct{})
	done := make(chan error, 1)

	var once sync.Once

	release := func() { once.Do(func() { close(hold) }) }
	t.Cleanup(release)

	go func() {
		done <- postgres.NewManager(handle).Do(context.WithoutCancel(t.Context()), func(ctx context.Context) error {
			err := fn(ctx)
			close(ready)

			if err != nil {
				return err
			}

			<-hold

			return nil
		})
	}()

	<-ready

	return release, done
}

// unitResult runs fn in a unit on handle in a goroutine of its own, for a
// writer the test expects to wait on a lock.
func unitResult(t *testing.T, handle postgres.Handle, fn func(ctx context.Context) error) <-chan error {
	t.Helper()

	done := make(chan error, 1)

	go func() { done <- postgres.NewManager(handle).Do(context.WithoutCancel(t.Context()), fn) }()

	return done
}

// nodeRejected stores a version on previous that the node rejected on its
// own, with the given deadline and rejection instant.
func (s *versionStore) nodeRejected(
	t *testing.T,
	vaultID ids.VaultID,
	previous string,
	receivedAt, deadline, rejectedAt time.Time,
) stored {
	t.Helper()

	version := versionOf(laterManifest(vaultID, 1, previous, receivedAt), vault.VersionStatusWithdrawn, receivedAt)
	version.WithdrawalCause = null.From(vault.WithdrawalCauseOwnRejection)
	// The invitation keeps the manifest's window, received before its end;
	// the version's deadline, which the eviction reads, is set apart.
	invitation := invitationOf(version)
	version.ExpiresAt = deadline

	s.asWorker(t, vaultID, func(ctx context.Context) error {
		err := s.versions.InsertVersion(ctx, version)
		if err != nil {
			return err
		}

		return s.versions.InsertInvitation(ctx, invitation)
	})

	row := stored{version: version, invitation: invitation}
	s.nodeRejects(t, row, rejectedAt)

	return row
}

func (s *versionStore) present(t *testing.T, vaultHash string) bool {
	t.Helper()

	_, found, err := s.versions.VersionByHash(t.Context(), vaultHash)
	require.NoError(t, err)

	return found
}

func (s *versionStore) invitationPresent(t *testing.T, vaultHash string) bool {
	t.Helper()

	_, found, err := s.versions.InvitationByHash(t.Context(), vaultHash)
	require.NoError(t, err)

	return found
}

// requireKept asserts each version and, when it has one, its invitation are
// still stored.
func (s *versionStore) requireKept(t *testing.T, rows ...stored) {
	t.Helper()

	for _, row := range rows {
		require.True(t, s.present(t, row.version.VaultHash), "version %s was evicted", row.version.VaultHash)
		require.True(t, s.invitationPresent(t, row.version.VaultHash),
			"invitation of %s was evicted", row.version.VaultHash)
	}
}

// requireGone asserts each version and its invitation are deleted.
func (s *versionStore) requireGone(t *testing.T, rows ...stored) {
	t.Helper()

	for _, row := range rows {
		require.False(t, s.present(t, row.version.VaultHash), "version %s was kept", row.version.VaultHash)
		require.False(t, s.invitationPresent(t, row.version.VaultHash),
			"invitation of %s was kept", row.version.VaultHash)
	}
}

// uuidArray is values as the text array a statement casts to uuid[]: the
// exec query mode sends a parameter in the text form of its Go type, and pgx
// has none for []uuid.UUID.
func uuidArray(values ...uuid.UUID) []string {
	texts := make([]string, 0, len(values))
	for _, id := range values {
		texts = append(texts, id.String())
	}

	return texts
}

func (s *versionStore) countRows(t *testing.T, statement string, arguments ...any) int {
	t.Helper()

	var count int
	require.NoError(t, s.owner.QueryRow(t.Context(), statement, arguments...).Scan(&count))

	return count
}

// The first version of a vault is its row: the resolver reads it from there,
// as the current final version while the chain reaches no further, and a
// joining vault's first version as the root of its lineage. The chain read
// alone is that version for an accepted vault, and nothing for a vault not
// on the node's chain or not stored.
func TestTheResolverReadsVersionZeroFromTheVaultRow(t *testing.T) {
	t.Parallel()

	store := newVersionStore(t, newTestDatabaseOnShared(t))
	accepted := store.acceptedVault(t)
	invited := store.invitedVault(t)
	joining := store.joiningVault(t, store.now)

	for _, tc := range []struct {
		row    *vault.Vault
		status vault.VersionStatus
		final  bool
	}{
		{accepted, vault.VersionStatusFinal, true},
		{invited, vault.VersionStatusPending, false},
		{joining, vault.VersionStatusProvisional, false},
	} {
		version, found, err := store.apiVersions.VersionByHash(t.Context(), tc.row.VaultHash)
		require.NoError(t, err)
		require.True(t, found)
		require.Equal(t, uint64(0), version.Sequence)
		require.Equal(t, tc.status, version.Status)
		require.Equal(t, tc.row.VaultHash, version.VaultHash)
		require.Equal(t, tc.row.VaultHash, version.Manifest.Hash())

		current, onChain, err := store.apiVersions.CurrentFinal(t.Context(), tc.row.VaultID)
		require.NoError(t, err)
		require.Equal(t, tc.final, onChain)

		if tc.final {
			require.Equal(t, version, current)
		}

		chain, err := store.versions.Chain(t.Context(), tc.row.VaultID)
		require.NoError(t, err)

		if tc.final {
			require.Equal(t, []vault.Version{version}, chain)
		} else {
			require.Empty(t, chain, "a vault not on the node's chain has a chain")
		}
	}

	chain, err := store.versions.Chain(t.Context(), ids.VaultID(uuid.New()))
	require.NoError(t, err)
	require.Empty(t, chain, "a vault the node holds no row of has a chain")

	store.read(t, func(ctx context.Context) error {
		memory, err := store.apiVersions.LoadMemory(ctx, accepted.VaultID)
		require.NoError(t, err)
		require.Equal(t, accepted, memory.Vault)
		require.Len(t, memory.Chain, 1)

		current, onChain := memory.CurrentFinal()
		require.True(t, onChain)
		require.Equal(t, accepted.VaultHash, current.VaultHash)

		return nil
	})

	_, found, err := store.apiVersions.VersionByHash(t.Context(), randomHash(t))
	require.NoError(t, err)
	require.False(t, found)
}

// A later version reads back as it was stored, from its own row, and once the
// chain advances onto it, as the current final version and as the chain's
// second link.
func TestTheResolverReadsALaterVersion(t *testing.T) {
	t.Parallel()

	store := newVersionStore(t, newTestDatabaseOnShared(t))
	parent := store.acceptedVault(t)
	final := store.proposal(t, parent.VaultID, parent.VaultHash, 1, vault.VersionStatusFinal, store.now)

	store.asWorker(t, parent.VaultID, func(ctx context.Context) error {
		affected, err := store.vaults.AdvanceFinal(ctx, parent.VaultID, 1, store.now)
		require.Equal(t, int64(1), affected)

		return err
	})

	version, found, err := store.apiVersions.VersionByHash(t.Context(), final.version.VaultHash)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, final.version.VaultHash, version.VaultHash)
	require.Equal(t, final.version.Manifest.Canonical(), version.Manifest.Canonical())
	require.Equal(t, final.version.Entry.Canonical(), version.Entry.Canonical())
	require.Equal(t, vault.VersionStatusFinal, version.Status)
	require.Equal(t, uint64(1), version.Sequence)
	require.Equal(t, parent.VaultHash, version.PreviousVaultHash)
	require.Equal(t, final.version.ExpiresAt, version.ExpiresAt)
	require.Equal(t, final.version.ReceivedAt, version.ReceivedAt)

	current, onChain, err := store.apiVersions.CurrentFinal(t.Context(), parent.VaultID)
	require.NoError(t, err)
	require.True(t, onChain)
	require.Equal(t, version, current)

	store.read(t, func(ctx context.Context) error {
		memory, err := store.apiVersions.LoadMemory(ctx, parent.VaultID)
		require.NoError(t, err)
		require.Len(t, memory.Chain, 2)
		require.Len(t, memory.Versions, 1)
		require.Len(t, memory.Invitations, 1)
		require.Equal(t, final.invitation.InvitationID, memory.Invitations[0].InvitationID)

		fromMemory, ok := memory.CurrentFinal()
		require.True(t, ok)
		require.Equal(t, version, fromMemory)

		chain, err := store.versions.Chain(ctx, parent.VaultID)
		require.NoError(t, err)
		require.Equal(t, memory.Chain, chain, "the chain read alone is not the chain of the vault's memory")

		return nil
	})
}

// Ten undecided versions of one previous version, in every status without a
// decision, admitted one after another: the bound keeps the eight newest and
// evicts the two oldest with their invitations. Versions of another previous
// version, older than all of them, are not touched.
func TestUndecidedVersionsAreBoundedPerPredecessor(t *testing.T) {
	t.Parallel()

	store := newVersionStore(t, newTestDatabaseOnShared(t))
	parent := store.acceptedVault(t)
	other := hashOf("another previous version")

	elsewhere := []stored{
		store.admitted(t, parent.VaultID, other, vault.VersionStatusPending, store.now.Add(-time.Hour)),
		store.admitted(t, parent.VaultID, other, vault.VersionStatusPending, store.now.Add(-time.Hour+time.Second)),
	}

	statuses := []vault.VersionStatus{
		vault.VersionStatusPending, vault.VersionStatusRemovalOffer, vault.VersionStatusWithdrawn,
	}

	rows := make([]stored, 0, 10)
	for index := range 10 {
		rows = append(rows, store.admitted(t, parent.VaultID, parent.VaultHash,
			statuses[index%len(statuses)], store.now.Add(time.Duration(index)*time.Minute)))
	}

	store.requireGone(t, rows[0], rows[1])
	store.requireKept(t, rows[2:]...)
	store.requireKept(t, elsewhere...)
	require.Equal(t, vault.MaxUndecidedPerPredecessor, store.countRows(t,
		`SELECT count(*) FROM vault_versions WHERE vault_id = $1 AND previous_vault_hash = $2`,
		parent.VaultID.UUID(), parent.VaultHash))
}

// Eviction removes only a version nothing protects. A version the managers
// accepted or rejected, one the node rejected, a final version, a lineage
// entry and a removal offer a removal record names all survive, even when
// older than every undecided version; with eight undecided versions of which
// one is the named offer, room is still made, from the others.
func TestEvictionSkipsDecidedFinalAndReferencedRows(t *testing.T) {
	t.Parallel()

	store := newVersionStore(t, newTestDatabaseOnShared(t))
	parent := store.acceptedVault(t)
	previous := parent.VaultHash
	minute := func(minutes int) time.Time { return store.now.Add(time.Duration(minutes) * time.Minute) }

	accepted := store.proposal(t, parent.VaultID, previous, 1, vault.VersionStatusPending, minute(0))
	store.managerDecides(t, accepted, vault.InvitationStateAccepted)
	rejected := store.proposal(t, parent.VaultID, previous, 1, vault.VersionStatusPending, minute(1))
	store.managerDecides(t, rejected, vault.InvitationStateRejected)
	ownRejection := store.nodeRejected(t, parent.VaultID, previous, minute(2), minute(2), minute(3))
	final := store.proposal(t, parent.VaultID, previous, 1, vault.VersionStatusFinal, minute(3))

	entry := versionOf(laterManifest(parent.VaultID, 1, previous, minute(4)), vault.VersionStatusFinal, minute(4))
	store.asWorker(t, parent.VaultID, func(ctx context.Context) error {
		return store.versions.UpsertProvisional(ctx, parent.VaultID,
			[]artifacts.LineageEntry{*entry.Entry}, hashOf("a proposal"), minute(4))
	})

	offer := store.proposal(t, parent.VaultID, previous, 1, vault.VersionStatusRemovalOffer, minute(5))
	store.asAPI(t, parent.VaultID, func(ctx context.Context) error {
		recorded, err := store.apiVersions.InsertRemovalRecord(ctx, parent.VaultID, vault.RemovalRecord{
			PreviousVaultHash: previous, RemovingVaultHash: offer.version.VaultHash, RecordedAt: minute(5),
		})
		require.True(t, recorded)

		return err
	})

	// A record keeps the version it names whatever previous version it was
	// filed under.
	misfiled := store.proposal(t, parent.VaultID, previous, 1, vault.VersionStatusRemovalOffer, minute(6))
	store.asAPI(t, parent.VaultID, func(ctx context.Context) error {
		recorded, err := store.apiVersions.InsertRemovalRecord(ctx, parent.VaultID, vault.RemovalRecord{
			PreviousVaultHash: hashOf("another previous version"),
			RemovingVaultHash: misfiled.version.VaultHash, RecordedAt: minute(6),
		})
		require.True(t, recorded)

		return err
	})

	undecided := make([]stored, 0, 6)
	for index := range 6 {
		undecided = append(undecided, store.admitted(t, parent.VaultID, previous,
			vault.VersionStatusPending, minute(10+index)))
	}

	// Eight undecided now, the two named offers the oldest of them.
	store.asWorker(t, parent.VaultID, func(ctx context.Context) error {
		room, err := store.versions.MakeRoomOnPredecessor(ctx, parent.VaultID, previous)
		require.True(t, room)

		return err
	})

	store.requireGone(t, undecided[0])
	store.requireKept(t, undecided[1:]...)
	store.requireKept(t, accepted, rejected, ownRejection, final, offer, misfiled)
	require.True(t, store.present(t, entry.VaultHash), "a lineage entry is not counted or evicted")
}

// A population already past the bound, which no insert made (a bound that
// was lower, a restore), does not answer "no room" while rows may go: one
// call evicts the oldest until the population is below the bound.
func TestAPopulationPastTheBoundIsBroughtBelowItInOneCall(t *testing.T) {
	t.Parallel()

	store := newVersionStore(t, newTestDatabaseOnShared(t))
	parent := store.acceptedVault(t)
	previous := parent.VaultHash

	rows := make([]stored, 0, 10)
	for index := range 10 {
		rows = append(rows, store.proposal(t, parent.VaultID, previous, 1, vault.VersionStatusPending,
			store.now.Add(time.Duration(index)*time.Minute)))
	}

	store.asWorker(t, parent.VaultID, func(ctx context.Context) error {
		room, err := store.versions.MakeRoomOnPredecessor(ctx, parent.VaultID, previous)
		require.True(t, room)

		return err
	})

	store.requireGone(t, rows[:3]...)
	store.requireKept(t, rows[3:]...)
}

// A final version stays final and a withdrawn version stays withdrawn: a
// status write leaves both where they are.
func TestAFinalOrWithdrawnVersionDoesNotMove(t *testing.T) {
	t.Parallel()

	store := newVersionStore(t, newTestDatabaseOnShared(t))
	parent := store.acceptedVault(t)
	final := store.proposal(t, parent.VaultID, parent.VaultHash, 1, vault.VersionStatusFinal, store.now)
	withdrawn := store.proposal(t, parent.VaultID, parent.VaultHash, 1, vault.VersionStatusWithdrawn, store.now)

	store.asWorker(t, parent.VaultID, func(ctx context.Context) error {
		for _, row := range []stored{final, withdrawn} {
			moved, err := store.versions.SetVersionStatus(
				ctx,
				row.version.VaultID,
				row.version.VaultHash,
				vault.VersionStatusPending,
				null.Null[vault.WithdrawalCause]{},
				nil,
				store.now,
			)
			require.NoError(t, err)
			require.Equal(t, int64(0), moved, "%s moved", row.version.Status)
		}

		return nil
	})

	for _, row := range []stored{final, withdrawn} {
		version, found, err := store.versions.VersionByHash(t.Context(), row.version.VaultHash)
		require.NoError(t, err)
		require.True(t, found)
		require.Equal(t, row.version.Status, version.Status)
	}
}

// The statements that move a version, record the managers' decision and
// record their revocation act only within the vault the caller names: given
// another vault's identifier, each writes nothing.
func TestAVersionAndItsInvitationMoveOnlyUnderTheirOwnVault(t *testing.T) {
	t.Parallel()

	store := newVersionStore(t, newTestDatabaseOnShared(t))
	parent := store.acceptedVault(t)
	other := store.acceptedVault(t)
	pending := store.proposal(t, parent.VaultID, parent.VaultHash, 1, vault.VersionStatusPending, store.now)
	accepted := store.proposal(t, parent.VaultID, parent.VaultHash, 1, vault.VersionStatusPending, store.now)
	acceptedInvitation := store.managerDecides(t, accepted, vault.InvitationStateAccepted)

	store.asWorker(t, other.VaultID, func(ctx context.Context) error {
		moved, err := store.versions.SetVersionStatus(ctx, other.VaultID, pending.version.VaultHash,
			vault.VersionStatusWithdrawn, null.From(vault.WithdrawalCauseRejected), nil, store.now)
		require.Equal(t, int64(0), moved, "a version moved under another vault")

		return err
	})

	decided := pending.invitation
	decided.VaultID = other.VaultID
	decided.State = vault.InvitationStateAccepted
	decided.Manager = &vault.StoredAcceptance{
		Source: vault.DecisionSourceManager, ArtifactBytes: []byte("manager accepted"),
		ArtifactHash: hashOf("manager accepted"), DecidedAt: store.now,
	}

	revoked := acceptedInvitation
	revoked.VaultID = other.VaultID
	revoked.Revocation = &vault.StoredAcceptance{
		Source: vault.DecisionSourceManager, ArtifactBytes: []byte("revocation"),
		ArtifactHash: hashOf("revocation"), DecidedAt: store.now,
	}

	store.asAPI(t, other.VaultID, func(ctx context.Context) error {
		affected, err := store.apiVersions.SetManagerDecision(ctx, decided)
		require.NoError(t, err)
		require.Equal(t, int64(0), affected, "a decision was recorded under another vault")

		affected, err = store.apiVersions.SetRevocation(ctx, revoked)
		require.Equal(t, int64(0), affected, "a revocation was recorded under another vault")

		return err
	})

	version, found, err := store.versions.VersionByHash(t.Context(), pending.version.VaultHash)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, vault.VersionStatusPending, version.Status)
}

// An invitation received at or after its deadline is stored open, like one
// whose deadline came while it was stored, so the deadline sweep finds it.
// One that arrives closed, expired already, is refused.
func TestAnInvitationReceivedAtItsDeadlineIsStoredOpen(t *testing.T) {
	t.Parallel()

	store := newVersionStore(t, newTestDatabaseOnShared(t))
	parent := store.acceptedVault(t)

	for index, lateBy := range []time.Duration{0, time.Second} {
		created := store.now.Add(-time.Hour - time.Duration(index)*time.Minute)
		version := versionOf(laterManifest(parent.VaultID, 1, parent.VaultHash, created),
			vault.VersionStatusPending, store.now)
		invitation := invitationOf(version)
		invitation.ReceivedAt = invitation.ExpiresAt.Add(lateBy)

		closed := invitation
		closed.ExpiredAt = null.From(invitation.ReceivedAt)
		err := store.workerUnit.Do(t.Context(), func(ctx context.Context) error {
			insertErr := store.versions.InsertVersion(ctx, version)
			if insertErr != nil {
				return insertErr
			}

			return store.versions.InsertInvitation(ctx, closed)
		})
		require.ErrorIs(t, err, errorz.StorageFailure, "an invitation was stored expired")
		require.False(t, store.present(t, version.VaultHash), "nothing of the unit was stored")

		store.asWorker(t, parent.VaultID, func(ctx context.Context) error {
			insertErr := store.versions.InsertVersion(ctx, version)
			if insertErr != nil {
				return insertErr
			}

			return store.versions.InsertInvitation(ctx, invitation)
		})

		stored, found, err := store.versions.InvitationByHash(t.Context(), version.VaultHash)
		require.NoError(t, err)
		require.True(t, found)
		require.Equal(t, vault.InvitationStatePending, stored.State)
	}
}

// The node's own rejections have a budget of their own: eight of them on a
// previous version neither count toward the undecided bound nor are evicted
// to make room for an undecided version.
func TestNodeRejectedRowsDoNotCountTowardTheUndecidedBound(t *testing.T) {
	t.Parallel()

	store := newVersionStore(t, newTestDatabaseOnShared(t))
	parent := store.acceptedVault(t)
	previous := parent.VaultHash

	rejections := make([]stored, 0, 8)
	for index := range 8 {
		received := store.now.Add(-48*time.Hour + time.Duration(index)*time.Minute)
		rejections = append(rejections, store.nodeRejected(t, parent.VaultID, previous,
			received, received, received.Add(time.Minute)))
	}

	undecided := make([]stored, 0, 8)
	for index := range 8 {
		undecided = append(undecided, store.admitted(t, parent.VaultID, previous,
			vault.VersionStatusPending, store.now.Add(time.Duration(index)*time.Minute)))
	}

	store.requireKept(t, undecided...)
	store.requireKept(t, rejections...)

	newest := store.admitted(t, parent.VaultID, previous, vault.VersionStatusPending, store.now.Add(time.Hour))

	store.requireGone(t, undecided[0])
	store.requireKept(t, append(undecided[1:], newest)...)
	store.requireKept(t, rejections...)
}

// ownRejectionSlot asks for room for one more own rejection at now.
func (s *versionStore) ownRejectionSlot(t *testing.T, vaultID ids.VaultID, previous string, now time.Time) bool {
	t.Helper()

	var room bool

	s.asWorker(t, vaultID, func(ctx context.Context) error {
		var err error
		room, err = s.versions.MakeRoomForOwnRejection(ctx, vaultID, previous, now)

		return err
	})

	return room
}

// Eight own rejections on one previous version fill the budget. A ninth slot
// is refused while each of them has its deadline or its rejection less than
// a day before the node's clock, by as little as one tick; once a row has
// both a day in the past to the instant, it and its invitation go and the
// slot is granted. Both sides of the cutoff are pinned: the rejection side on
// the oldest row, the deadline side on the next.
func TestOwnRejectionSlotsAreBoundedPerPredecessor(t *testing.T) {
	t.Parallel()

	const tick = time.Microsecond

	store := newVersionStore(t, newTestDatabaseOnShared(t))
	parent := store.acceptedVault(t)
	previous := parent.VaultHash
	base := store.now
	cutoff := base.Add(-vault.OwnRejectionRetention)

	// The oldest: deadline two days back, rejection exactly at the cutoff of
	// base. The second: rejection two days back, deadline one tick after the
	// cutoff of base. The rest: recent.
	oldest := store.nodeRejected(t, parent.VaultID, previous, base.Add(-72*time.Hour), base.Add(-48*time.Hour), cutoff)
	second := store.nodeRejected(t, parent.VaultID, previous,
		base.Add(-71*time.Hour), cutoff.Add(tick), base.Add(-48*time.Hour))

	fresh := func(index int) stored {
		received := base.Add(-time.Hour + time.Duration(index)*time.Minute)

		return store.nodeRejected(t, parent.VaultID, previous, received, base.Add(time.Hour), received.Add(time.Second))
	}

	rest := make([]stored, 0, 7)
	for index := range 6 {
		rest = append(rest, fresh(index))
	}

	require.True(t, store.ownRejectionSlot(t, parent.VaultID, hashOf("an empty previous version"), base),
		"another previous version has its own budget")

	require.False(t, store.ownRejectionSlot(t, parent.VaultID, previous, base.Add(-tick)),
		"the oldest rejection is one tick inside its margin")
	store.requireKept(t, append([]stored{oldest, second}, rest...)...)

	require.True(t, store.ownRejectionSlot(t, parent.VaultID, previous, base),
		"a rejection exactly at the cutoff may go")
	store.requireGone(t, oldest)
	store.requireKept(t, append([]stored{second}, rest...)...)

	// Eight again: the second row's deadline is one tick inside at base and
	// exactly at the cutoff one tick later.
	rest = append(rest, fresh(6))

	require.False(t, store.ownRejectionSlot(t, parent.VaultID, previous, base),
		"the deadline is one tick inside its margin")
	store.requireKept(t, append([]stored{second}, rest...)...)

	require.True(t, store.ownRejectionSlot(t, parent.VaultID, previous, base.Add(tick)),
		"a deadline exactly at the cutoff may go")
	store.requireGone(t, second)
	store.requireKept(t, rest...)

	// Seven left: the next slot needs no eviction.
	require.True(t, store.ownRejectionSlot(t, parent.VaultID, previous, base.Add(tick)))
	store.requireKept(t, rest...)
}

// A rejection whose deadline is not yet a day in the past is kept however
// old the rejection is, by as little as one tick, and so is one whose
// deadline is still ahead: the margin protects against a node clock that
// steps back across the deadline. At the cutoff to the instant it may go.
func TestANodeRejectedRowInsideItsMarginIsNeverEvicted(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name     string
		deadline time.Duration
		evicted  bool
	}{
		{"deadline one tick inside the margin", -vault.OwnRejectionRetention + time.Microsecond, false},
		{"deadline exactly at the cutoff", -vault.OwnRejectionRetention, true},
		{"deadline 23h59m in the past", -(23*time.Hour + 59*time.Minute), false},
		{"deadline ahead", time.Hour, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			store := newVersionStore(t, newTestDatabaseOnShared(t))
			parent := store.acceptedVault(t)
			previous := parent.VaultHash

			old := store.nodeRejected(t, parent.VaultID, previous,
				store.now.Add(-72*time.Hour), store.now.Add(tc.deadline), store.now.Add(-48*time.Hour))

			fresh := make([]stored, 0, 7)
			for index := range 7 {
				received := store.now.Add(-time.Hour + time.Duration(index)*time.Minute)
				fresh = append(fresh, store.nodeRejected(t, parent.VaultID, previous,
					received, store.now.Add(time.Hour), store.now))
			}

			require.Equal(t, tc.evicted, store.ownRejectionSlot(t, parent.VaultID, previous, store.now))
			store.requireKept(t, fresh...)

			if tc.evicted {
				store.requireGone(t, old)
			} else {
				store.requireKept(t, old)
			}
		})
	}
}

// The undecided bound is kept under two writers of one previous version: the
// second waits on the vault lock the first holds, then counts what the first
// committed, so the bound holds after both.
func TestTwoWritersOnOnePredecessorKeepTheBound(t *testing.T) {
	t.Parallel()

	store := newVersionStore(t, newTestDatabase(t))
	parent := store.acceptedVault(t)
	previous := parent.VaultHash

	for index := range vault.MaxUndecidedPerPredecessor {
		store.admitted(t, parent.VaultID, previous, vault.VersionStatusPending,
			store.now.Add(time.Duration(index)*time.Minute))
	}

	write := func(handle postgres.Handle, receivedAt time.Time) func(ctx context.Context) error {
		repo := postgres.NewVaultVersionRepo(handle)
		version := versionOf(laterManifest(parent.VaultID, 1, previous, receivedAt), vault.VersionStatusPending,
			receivedAt)

		return func(ctx context.Context) error {
			_, _, err := postgres.NewVaultRepo(handle).GetLockByVaultID(ctx, parent.VaultID)
			if err != nil {
				return err
			}

			_, err = repo.MakeRoomOnPredecessor(ctx, parent.VaultID, previous)
			if err != nil {
				return err
			}

			err = repo.InsertVersion(ctx, version)
			if err != nil {
				return err
			}

			return repo.InsertInvitation(ctx, invitationOf(version))
		}
	}

	second := store.secondWorker(t)
	release, first := heldUnit(t, store.worker, write(store.worker, store.now.Add(time.Hour)))
	waiting := unitResult(t, second, write(second, store.now.Add(2*time.Hour)))

	pgtest.AwaitRowLockWaiters(t, store.testDB.clone, 1, 5*time.Second,
		"the second writer must wait on the vault lock the first holds")
	release()

	require.NoError(t, <-first)
	require.NoError(t, <-waiting)
	require.Equal(t, vault.MaxUndecidedPerPredecessor, store.countRows(t,
		`SELECT count(*) FROM vault_versions WHERE vault_id = $1 AND previous_vault_hash = $2`,
		parent.VaultID.UUID(), previous))
}

// secondWorker is another connection of the signer process, for a writer
// racing the first.
func (s *versionStore) secondWorker(t *testing.T) postgres.Handle {
	t.Helper()

	return postgres.NewHandle(connectAsRole(t, s.testDB, signerRole))
}

// What the decoders read was stored from a hub's input: a row they do not
// understand is a storage failure, never a zero value.
func TestAStoredVersionThatIsNotItsManifestIsAStorageFailure(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name     string
		manifest func(vault.Version) []byte
	}{
		{"another version's manifest", func(row vault.Version) []byte {
			return laterManifest(row.VaultID, 1, row.PreviousVaultHash, row.ReceivedAt).Canonical()
		}},
		{"bytes that are no manifest", func(vault.Version) []byte { return []byte("not a manifest") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			store := newVersionStore(t, newTestDatabaseOnShared(t))
			parent := store.acceptedVault(t)
			row := store.proposal(t, parent.VaultID, parent.VaultHash, 1, vault.VersionStatusPending, store.now)

			_, err := store.owner.Exec(t.Context(),
				`UPDATE vault_versions SET manifest_canonical = $2 WHERE vault_hash = $1`,
				row.version.VaultHash, tc.manifest(row.version))
			require.NoError(t, err)

			_, _, err = store.versions.VersionByHash(t.Context(), row.version.VaultHash)
			require.ErrorIs(t, err, errorz.StorageFailure)
		})
	}
}

// lineageEntry is a later entry of a joining vault's lineage.
func lineageEntry(vaultID ids.VaultID, sequence uint64, previous string, created time.Time) artifacts.LineageEntry {
	return artifacts.LineageEntry{Manifest: laterManifest(vaultID, sequence, previous, created), Acceptances: nil}
}

func (s *versionStore) provisionalRows(t *testing.T, vaultID ids.VaultID) map[string]string {
	t.Helper()

	rows, err := s.owner.Query(t.Context(),
		`SELECT vault_hash, bound_to_hash FROM vault_versions WHERE vault_id = $1 AND status = 'provisional'`,
		vaultID.UUID())
	require.NoError(t, err)

	bound := map[string]string{}

	for rows.Next() {
		var hash, boundTo string
		require.NoError(t, rows.Scan(&hash, &boundTo))
		bound[hash] = boundTo
	}

	require.NoError(t, rows.Err())

	return bound
}

// newcomerProposal stores a joining node's proposal after its lineage
// entries, as the signer process does.
func (s *versionStore) newcomerProposal(
	t *testing.T,
	joining *vault.Vault,
	entries []artifacts.LineageEntry,
	receivedAt time.Time,
) stored {
	t.Helper()

	previous, sequence := joining.VaultHash, uint64(1)
	if len(entries) > 0 {
		last := entries[len(entries)-1].Manifest
		previous, sequence = last.Hash(), last.Sequence+1
	}

	version := versionOf(laterManifest(joining.VaultID, sequence, previous, receivedAt), vault.VersionStatusPending,
		receivedAt)
	invitation := invitationOf(version)

	s.asWorker(t, joining.VaultID, func(ctx context.Context) error {
		err := s.versions.UpsertProvisional(ctx, joining.VaultID, entries, version.VaultHash, receivedAt)
		if err != nil {
			return err
		}

		err = s.versions.InsertVersion(ctx, version)
		if err != nil {
			return err
		}

		return s.versions.InsertInvitation(ctx, invitation)
	})

	return stored{version: version, invitation: invitation}
}

// Two proposals over the same lineage share one set of lineage rows, which
// name the newest of them; a third on a fork adds only the entry that
// differs. Pruning keeps every row some stored proposal reaches and deletes
// a row once no proposal reaches it.
func TestProvisionalRowsAreReusedAcrossProposals(t *testing.T) {
	t.Parallel()

	store := newVersionStore(t, newTestDatabaseOnShared(t))
	joining := store.joiningVault(t, store.now)
	first := lineageEntry(joining.VaultID, 1, joining.VaultHash, store.now)
	second := lineageEntry(joining.VaultID, 2, first.Manifest.Hash(), store.now)
	fork := lineageEntry(joining.VaultID, 2, first.Manifest.Hash(), store.now.Add(time.Minute))

	shared := []artifacts.LineageEntry{first, second}
	firstProposal := store.newcomerProposal(t, joining, shared, store.now)
	secondProposal := store.newcomerProposal(t, joining, shared, store.now.Add(time.Second))

	require.Equal(t, map[string]string{
		first.Manifest.Hash():  secondProposal.version.VaultHash,
		second.Manifest.Hash(): secondProposal.version.VaultHash,
	}, store.provisionalRows(t, joining.VaultID))

	store.read(t, func(ctx context.Context) error {
		memory, err := store.apiVersions.LoadMemory(ctx, joining.VaultID)
		require.NoError(t, err)

		for _, proposal := range []stored{firstProposal, secondProposal} {
			lineage, ok := memory.NewcomerLineage(proposal.version.VaultHash)
			require.True(t, ok)
			require.Len(t, lineage, 3)
			require.Equal(t, second.Canonical(), lineage[2].Canonical())
		}

		return nil
	})

	forkProposal := store.newcomerProposal(t, joining, []artifacts.LineageEntry{first, fork},
		store.now.Add(2*time.Second))
	require.Len(t, store.provisionalRows(t, joining.VaultID), 3)

	prune := func() int64 {
		var pruned int64

		store.asWorker(t, joining.VaultID, func(ctx context.Context) error {
			var err error
			pruned, err = store.versions.PruneProvisional(ctx, joining.VaultID)

			return err
		})

		return pruned
	}

	require.Equal(t, int64(0), prune(), "every row is on a stored proposal's path")

	drop := func(row stored) {
		store.asWorker(t, joining.VaultID, func(ctx context.Context) error {
			dropped, err := store.versions.DropProposal(ctx, joining.VaultID, row.version.VaultHash)
			require.Equal(t, int64(1), dropped)

			return err
		})
	}

	drop(forkProposal)
	store.requireGone(t, forkProposal)
	require.Equal(t, int64(1), prune())
	require.Equal(t, map[string]string{
		first.Manifest.Hash(): forkProposal.version.VaultHash, second.Manifest.Hash(): secondProposal.version.VaultHash,
	}, store.provisionalRows(t, joining.VaultID), "the shared entry is kept, the fork's own entry goes")

	drop(firstProposal)
	require.Equal(t, int64(0), prune(), "secondProposal still reaches both entries")

	drop(secondProposal)
	require.Equal(t, int64(2), prune())
	require.Empty(t, store.provisionalRows(t, joining.VaultID))
}

// A lineage entry is never written over a version stored as anything else:
// the whole call stores nothing and answers with a sentinel the caller can
// tell apart from a storage failure.
func TestALineageEntryStoredAsAProposalIsNotOverwritten(t *testing.T) {
	t.Parallel()

	store := newVersionStore(t, newTestDatabaseOnShared(t))
	joining := store.joiningVault(t, store.now)
	proposal := store.newcomerProposal(t, joining, nil, store.now)
	asEntry := artifacts.LineageEntry{Manifest: proposal.version.Manifest, Acceptances: nil}
	next := lineageEntry(joining.VaultID, 2, proposal.version.VaultHash, store.now)

	err := store.workerUnit.Do(t.Context(), func(ctx context.Context) error {
		return store.versions.UpsertProvisional(ctx, joining.VaultID,
			[]artifacts.LineageEntry{asEntry, next}, hashOf("a later proposal"), store.now)
	})
	require.ErrorIs(t, err, postgres.ErrLineageEntryAlreadyStored)
	require.NotErrorIs(t, err, errorz.StorageFailure)

	require.False(t, store.present(t, next.Manifest.Hash()), "no entry of the call is stored")

	version, found, err := store.versions.VersionByHash(t.Context(), proposal.version.VaultHash)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, vault.VersionStatusPending, version.Status)
	require.Empty(t, version.BoundTo)
}

// A joining vault whose managers decided nothing may take a different first
// version, and loses its lineage entries with it; once a manager decided on
// one of its invitations its first version is fixed.
func TestReplaceJoiningRootRefusedOnceDecided(t *testing.T) {
	t.Parallel()

	store := newVersionStore(t, newTestDatabaseOnShared(t))
	vaultID := uuid.Must(uuid.NewV7())
	first := newSeatedRoot(t, vaultID, store.now.Add(-time.Hour)).entry(t, store.now)
	joining := store.joiningVaultOn(t, first)
	entry := lineageEntry(joining.VaultID, 1, joining.VaultHash, store.now)
	proposal := store.newcomerProposal(t, joining, []artifacts.LineageEntry{entry}, store.now)

	replace := func(root artifacts.LineageEntry) int64 {
		var affected int64

		store.asWorker(t, joining.VaultID, func(ctx context.Context) error {
			var err error
			affected, err = store.vaults.ReplaceJoiningRoot(ctx, joining.VaultID, root, store.now.Add(time.Minute))

			return err
		})

		return affected
	}

	require.Equal(t, int64(0), replace(first), "the same root is no replacement")

	root := newSeatedRoot(t, vaultID, store.now.Add(-2*time.Hour)).entry(t, store.now)
	require.Equal(t, int64(1), replace(root))
	require.Equal(t, root.Manifest.Hash(), store.reload(t, joining.VaultID).VaultHash)
	require.Empty(t, store.provisionalRows(t, joining.VaultID))
	store.requireKept(t, proposal)

	store.managerDecides(t, proposal, vault.InvitationStateRejected)

	require.Equal(t, int64(0), replace(newSeatedRoot(t, vaultID, store.now.Add(-3*time.Hour)).entry(t, store.now)))
	require.Equal(t, root.Manifest.Hash(), store.reload(t, joining.VaultID).VaultHash)
}

// The chain grows one version at a time, onto a final version stored at the
// next depth, and only in a vault on the node's chain.
func TestAdvanceFinalMovesOnlyFromThePreviousSequence(t *testing.T) {
	t.Parallel()

	store := newVersionStore(t, newTestDatabaseOnShared(t))
	parent := store.acceptedVault(t)
	joining := store.joiningVault(t, store.now)

	advance := func(vaultID ids.VaultID, sequence uint64) int64 {
		var affected int64

		store.asWorker(t, vaultID, func(ctx context.Context) error {
			var err error
			affected, err = store.vaults.AdvanceFinal(ctx, vaultID, sequence, store.now)

			return err
		})

		return affected
	}

	first := store.proposal(t, parent.VaultID, parent.VaultHash, 1, vault.VersionStatusFinal, store.now)
	require.Equal(t, int64(0), advance(parent.VaultID, 2), "no final version at depth 2, and the chain is at 0")
	require.Equal(t, int64(1), advance(parent.VaultID, 1))
	require.Equal(t, int64(0), advance(parent.VaultID, 1), "the chain is at 1 already")
	require.Equal(t, int64(0), advance(parent.VaultID, 2), "no final version stored at depth 2")

	store.proposal(t, parent.VaultID, first.version.VaultHash, 2, vault.VersionStatusFinal, store.now)
	require.Equal(t, int64(1), advance(parent.VaultID, 2))
	require.Equal(t, uint64(2), store.reload(t, parent.VaultID).FinalSequence)

	store.proposal(t, joining.VaultID, joining.VaultHash, 1, vault.VersionStatusFinal, store.now)
	require.Equal(t, int64(0), advance(joining.VaultID, 1), "a joining vault is not on the node's chain")
}

// Only a joining vault joins the chain, once, at the depth of a final
// proposal its managers accepted and did not revoke; state and depth move in
// one statement.
func TestJoinChainMovesOnlyAJoiningVault(t *testing.T) {
	t.Parallel()

	store := newVersionStore(t, newTestDatabaseOnShared(t))
	joining := store.joiningVault(t, store.now)
	parent := store.acceptedVault(t)

	join := func(vaultID ids.VaultID, sequence uint64) int64 {
		var affected int64

		store.asWorker(t, vaultID, func(ctx context.Context) error {
			var err error
			affected, err = store.vaults.JoinChain(ctx, vaultID, sequence, store.now)

			return err
		})

		return affected
	}

	proposal := store.proposal(t, joining.VaultID, joining.VaultHash, 1, vault.VersionStatusPending, store.now)
	store.asWorker(t, joining.VaultID, func(ctx context.Context) error {
		moved, err := store.versions.SetVersionStatus(
			ctx,
			proposal.version.VaultID,
			proposal.version.VaultHash,
			vault.VersionStatusFinal,
			null.Null[vault.WithdrawalCause]{},
			&artifacts.LineageEntry{Manifest: proposal.version.Manifest},
			store.now,
		)
		require.Equal(t, int64(1), moved)

		return err
	})

	require.Equal(t, int64(0), join(joining.VaultID, 1), "no manager accepted the proposal")

	store.managerDecides(t, proposal, vault.InvitationStateAccepted)
	require.Equal(t, int64(0), join(joining.VaultID, 2), "no final version at depth 2")
	require.Equal(t, int64(1), join(joining.VaultID, 1))

	joined := store.reload(t, joining.VaultID)
	require.Equal(t, vault.StateJoined, joined.State)
	require.Equal(t, uint64(1), joined.FinalSequence)
	require.Equal(t, int64(0), join(joining.VaultID, 1), "a joined vault does not join again")

	current, onChain, err := store.versions.CurrentFinal(t.Context(), joining.VaultID)
	require.NoError(t, err)
	require.True(t, onChain)
	require.Equal(t, proposal.version.VaultHash, current.VaultHash)

	store.proposal(t, parent.VaultID, parent.VaultHash, 1, vault.VersionStatusFinal, store.now)
	require.Equal(t, int64(0), join(parent.VaultID, 1), "an accepted vault is not joining")
}

// invitationPage lists one page of the managers' invitations.
func (s *versionStore) invitationPage(
	t *testing.T,
	order string,
	limit, page int,
	shown ...vault.ShownState,
) []vault.InvitationRow {
	t.Helper()

	desc := order[0] == '-'
	field := order
	if desc {
		field = order[1:]
	}

	pager := collectionPager(t, []string{"received_at", "expires_at"}, field, desc, limit, page)

	rows, err := s.apiVersions.SelectInvitations(t.Context(), pager, vault.InvitationQuery{Shown: shown, Now: s.now})
	require.NoError(t, err)

	return rows
}

// requireListAndCountAgree fails when the list's statement and the count's
// disagree on the shown state of any stored invitation: the two statements
// repeat one rule, and each line must be counted under exactly the state it
// is listed with, and under no other.
func (s *versionStore) requireListAndCountAgree(t *testing.T) {
	t.Helper()

	for _, row := range s.invitationPage(t, "received_at", 100, 1) {
		for _, state := range vault.ShownStateValues() {
			count, err := s.apiVersions.CountInvitations(t.Context(), vault.InvitationQuery{
				Shown: []vault.ShownState{state}, InvitationID: null.From(row.InvitationID),
				Kind: null.From(row.Kind), Now: s.now,
			})
			require.NoError(t, err)

			want := int64(0)
			if state == row.ShownState {
				want = 1
			}

			require.Equal(t, want, count, "invitation %s is listed %s and counted %s %d times",
				row.InvitationID, row.ShownState, state, count)
		}
	}
}

// shownOf is the shown state of every invitation of the managers' list.
func (s *versionStore) shownOf(t *testing.T) map[ids.InvitationID]vault.ShownState {
	t.Helper()

	shown := map[ids.InvitationID]vault.ShownState{}
	for _, row := range s.invitationPage(t, "received_at", 100, 1) {
		shown[row.InvitationID] = row.ShownState
	}

	return shown
}

func invitationIDs(rows []vault.InvitationRow) []ids.InvitationID {
	result := make([]ids.InvitationID, 0, len(rows))
	for _, row := range rows {
		result = append(result, row.InvitationID)
	}

	return result
}

// The managers' list is one list over both kinds: the first versions of
// vaults and the later versions' invitations, under one filter on the shown
// state and one order. A joining vault is not listed as a vault; its
// proposal is listed as a later version. A pending invitation whose deadline
// came by the reader's clock is listed expired before the sweep records it.
func TestTheInvitationListSpansBothKindsWithOneSortAndFilter(t *testing.T) {
	t.Parallel()

	store := newVersionStore(t, newTestDatabase(t))
	minute := func(minutes int) time.Time { return store.now.Add(time.Duration(minutes) * time.Minute) }

	invited := store.invitedVault(t)
	accepted := store.acceptedVault(t)
	joining := store.joiningVault(t, minute(0))

	pending := store.proposal(t, accepted.VaultID, accepted.VaultHash, 1, vault.VersionStatusPending, minute(1))
	final := store.proposal(t, accepted.VaultID, accepted.VaultHash, 1, vault.VersionStatusPending, minute(2))
	store.managerDecides(t, final, vault.InvitationStateAccepted)
	store.asWorker(t, accepted.VaultID, func(ctx context.Context) error {
		_, err := store.versions.SetVersionStatus(
			ctx,
			final.version.VaultID,
			final.version.VaultHash,
			vault.VersionStatusFinal,
			null.Null[vault.WithdrawalCause]{},
			&artifacts.LineageEntry{Manifest: final.version.Manifest},
			minute(2),
		)

		return err
	})
	withdrawn := store.proposal(t, accepted.VaultID, accepted.VaultHash, 1, vault.VersionStatusWithdrawn, minute(3))
	revoked := store.proposal(t, accepted.VaultID, accepted.VaultHash, 1, vault.VersionStatusPending, minute(4))
	revokedInvitation := store.managerDecides(t, revoked, vault.InvitationStateAccepted)
	revokedInvitation.Revocation = &vault.StoredAcceptance{
		Source: vault.DecisionSourceManager, ArtifactBytes: []byte("revocation"),
		ArtifactHash: hashOf("revocation"), DecidedAt: minute(5),
	}
	store.asAPI(t, accepted.VaultID, func(ctx context.Context) error {
		affected, err := store.apiVersions.SetRevocation(ctx, revokedInvitation)
		require.Equal(t, int64(1), affected)

		return err
	})
	ownRejection := store.nodeRejected(t, accepted.VaultID, accepted.VaultHash, minute(5), minute(5), minute(6))
	expired := store.proposal(t, accepted.VaultID, accepted.VaultHash, 1, vault.VersionStatusPending, minute(6))
	store.asWorker(t, accepted.VaultID, func(ctx context.Context) error {
		affected, err := store.versions.MarkExpired(ctx, accepted.VaultID, expired.version.VaultHash, minute(7))
		require.Equal(t, int64(1), affected)

		return err
	})
	rejected := store.proposal(t, accepted.VaultID, accepted.VaultHash, 1, vault.VersionStatusPending, minute(7))
	store.managerDecides(t, rejected, vault.InvitationStateRejected)
	newcomer := store.newcomerProposal(t, joining, nil, minute(8))
	overdue := store.proposal(t, accepted.VaultID, accepted.VaultHash, 1, vault.VersionStatusPending, minute(-61))

	shown := map[ids.InvitationID]vault.ShownState{
		ids.InvitationID(invited.VaultID): "pending", ids.InvitationID(accepted.VaultID): "accepted",
		pending.invitation.InvitationID: "pending", final.invitation.InvitationID: "final",
		withdrawn.invitation.InvitationID: "withdrawn", revoked.invitation.InvitationID: "withdrawn",
		ownRejection.invitation.InvitationID: "rejected", expired.invitation.InvitationID: "expired",
		rejected.invitation.InvitationID: "rejected", newcomer.invitation.InvitationID: "pending",
		overdue.invitation.InvitationID: "expired",
	}

	all := store.invitationPage(t, "received_at", 100, 1)
	require.Len(t, all, len(shown))

	for _, row := range all {
		require.Equal(t, shown[row.InvitationID], row.ShownState, "invitation %s", row.InvitationID)
		require.NotEqual(t, ids.InvitationID(joining.VaultID), row.InvitationID, "a joining vault is not listed")

		wantKind := vault.InvitationKindReplacement
		firstVersion := row.InvitationID == ids.InvitationID(invited.VaultID) ||
			row.InvitationID == ids.InvitationID(accepted.VaultID)

		if firstVersion {
			wantKind = vault.InvitationKindVault
			require.Equal(t, uint64(0), row.Sequence)
		}

		require.Equal(t, wantKind, row.Kind)
	}

	filtered := store.invitationPage(t, "-received_at", 100, 1, "final", "withdrawn")
	require.Equal(t, []ids.InvitationID{
		revoked.invitation.InvitationID, withdrawn.invitation.InvitationID, final.invitation.InvitationID,
	}, invitationIDs(filtered))

	rejections := store.invitationPage(t, "-received_at", 100, 1, "rejected")
	require.Equal(t, []ids.InvitationID{rejected.invitation.InvitationID, ownRejection.invitation.InvitationID},
		invitationIDs(rejections), "the node's own rejection is shown as a rejection of this signer")

	count, err := store.apiVersions.CountInvitations(t.Context(), vault.InvitationQuery{
		Shown: []vault.ShownState{"final", "withdrawn"},
	})
	require.NoError(t, err)
	require.Equal(t, int64(3), count)

	count, err = store.apiVersions.CountInvitations(t.Context(), vault.InvitationQuery{})
	require.NoError(t, err)
	require.Equal(t, int64(len(shown)), count)

	ascending := invitationIDs(store.invitationPage(t, "received_at", 100, 1))
	descending := invitationIDs(store.invitationPage(t, "-received_at", 100, 1))
	require.Equal(t, ascending[len(ascending)-1], newcomer.invitation.InvitationID, "the newest is received last")
	require.Equal(t, descending[0], newcomer.invitation.InvitationID)

	deadlines := map[ids.InvitationID]time.Time{
		ids.InvitationID(invited.VaultID): invited.ExpiresAt, ids.InvitationID(accepted.VaultID): accepted.ExpiresAt,
	}
	for _, row := range []stored{pending, final, withdrawn, revoked, ownRejection, expired, rejected, newcomer, overdue} {
		deadlines[row.invitation.InvitationID] = row.invitation.ExpiresAt
	}

	byDeadline := store.invitationPage(t, "expires_at", 100, 1)
	byDeadlineDesc := store.invitationPage(t, "-expires_at", 100, 1)

	for _, row := range byDeadline {
		require.Equal(t, deadlines[row.InvitationID], row.ExpiresAt, "invitation %s", row.InvitationID)
	}

	wantByDeadline := make([]ids.InvitationID, 0, len(deadlines))
	for id := range deadlines {
		wantByDeadline = append(wantByDeadline, id)
	}

	slices.SortFunc(wantByDeadline, func(a, b ids.InvitationID) int {
		if order := deadlines[a].Compare(deadlines[b]); order != 0 {
			return order
		}

		left, right := a.UUID(), b.UUID()

		return bytes.Compare(left[:], right[:])
	})

	require.Equal(t, wantByDeadline, invitationIDs(byDeadline), "earliest deadline first, then by id")
	require.Equal(t, invitationIDs(byDeadline), reversed(invitationIDs(byDeadlineDesc)),
		"the descending order is the ascending one reversed, ties included")

	paged := append(store.invitationPage(t, "expires_at", 4, 1), store.invitationPage(t, "expires_at", 4, 2)...)
	paged = append(paged, store.invitationPage(t, "expires_at", 4, 3)...)
	require.Equal(t, invitationIDs(byDeadline), invitationIDs(paged), "pages partition the list")

	_, err = store.apiVersions.SelectInvitations(t.Context(),
		collectionPager(t, []string{"state"}, "state", false, 10, 1), vault.InvitationQuery{})
	require.ErrorIs(t, err, errorz.StorageFailure, "the list has no state order")

	store.requireListAndCountAgree(t)
}

// A stored invitation is open only while the node could still take its
// version: in a vault the node holds, the version follows the node's current
// final version one deeper, no conflict is recorded in the vault and the node
// still holds its seat; in a vault it is joining, the proposal it stored. An
// undecided invitation the node can no longer take -- a version on an earlier
// version of its chain, one in a vault with a conflict, one in a vault it
// left -- is shown withdrawn, whatever its deadline did; one it decided keeps
// its decision.
func TestAnInvitationTheNodeCanNoLongerTakeIsShownWithdrawn(t *testing.T) {
	t.Parallel()

	store := newVersionStore(t, newTestDatabase(t))
	minute := func(minutes int) time.Time { return store.now.Add(time.Duration(minutes) * time.Minute) }

	moved := store.acceptedVault(t)
	behind := store.proposal(t, moved.VaultID, moved.VaultHash, 1, vault.VersionStatusPending, minute(1))
	behindExpired := store.proposal(t, moved.VaultID, moved.VaultHash, 1, vault.VersionStatusPending, minute(2))
	store.asWorker(t, moved.VaultID, func(ctx context.Context) error {
		affected, err := store.versions.MarkExpired(ctx, moved.VaultID, behindExpired.version.VaultHash, minute(2))
		require.Equal(t, int64(1), affected)

		return err
	})
	behindAccepted := store.proposal(t, moved.VaultID, moved.VaultHash, 1, vault.VersionStatusPending, minute(3))
	store.managerDecides(t, behindAccepted, vault.InvitationStateAccepted)
	final := store.proposal(t, moved.VaultID, moved.VaultHash, 1, vault.VersionStatusFinal, minute(4))
	store.asWorker(t, moved.VaultID, func(ctx context.Context) error {
		affected, err := store.vaults.AdvanceFinal(ctx, moved.VaultID, 1, minute(4))
		require.Equal(t, int64(1), affected)

		return err
	})
	next := store.proposal(t, moved.VaultID, final.version.VaultHash, 2, vault.VersionStatusPending, minute(5))
	deeper := store.proposal(t, moved.VaultID, next.version.VaultHash, 3, vault.VersionStatusPending, minute(6))

	conflicted := store.acceptedVault(t)
	beforeConflict := store.proposal(t, conflicted.VaultID, conflicted.VaultHash, 1, vault.VersionStatusPending,
		minute(7))
	own := lineageEntry(conflicted.VaultID, 1, conflicted.VaultHash, store.now)
	other := lineageEntry(conflicted.VaultID, 1, conflicted.VaultHash, store.now)
	store.asWorker(t, conflicted.VaultID, func(ctx context.Context) error {
		recorded, err := store.versions.InsertConflict(ctx, conflicted.VaultID, vault.Conflict{
			OwnVaultHash: own.Manifest.Hash(), ConflictingVaultHash: other.Manifest.Hash(),
			Own: own, Conflicting: other, RecordedAt: store.now,
		})
		require.True(t, recorded)

		return err
	})

	left := store.acceptedVault(t)
	beforeLeaving := store.proposal(t, left.VaultID, left.VaultHash, 1, vault.VersionStatusPending, minute(8))
	store.asWorker(t, left.VaultID, func(ctx context.Context) error {
		affected, err := store.vaults.SetMembership(ctx, left.VaultID, vault.MembershipReplaced, minute(8))
		require.Equal(t, int64(1), affected)

		return err
	})

	joining := store.joiningVault(t, store.now)
	newcomer := store.newcomerProposal(t, joining, nil, minute(9))

	shown := store.shownOf(t)
	require.Equal(t, vault.ShownStateWithdrawn, shown[behind.invitation.InvitationID],
		"a version on an earlier version of the chain")
	require.Equal(t, vault.ShownStateWithdrawn, shown[behindExpired.invitation.InvitationID],
		"an expired version on an earlier version of the chain")
	require.Equal(t, vault.ShownStateAccepted, shown[behindAccepted.invitation.InvitationID],
		"a decided version keeps the managers' decision")
	require.Equal(t, vault.ShownStateFinal, shown[final.invitation.InvitationID],
		"a final version is final, whoever decided its invitation")
	require.Equal(t, vault.ShownStatePending, shown[next.invitation.InvitationID], "the next version")
	require.Equal(t, vault.ShownStateWithdrawn, shown[deeper.invitation.InvitationID],
		"a version deeper than the next one")
	require.Equal(t, vault.ShownStateWithdrawn, shown[beforeConflict.invitation.InvitationID],
		"a vault with a recorded conflict takes no later version")
	require.Equal(t, vault.ShownStateWithdrawn, shown[beforeLeaving.invitation.InvitationID],
		"a vault the node left takes no later version")
	require.Equal(t, vault.ShownStatePending, shown[newcomer.invitation.InvitationID],
		"a joining vault's stored proposal")

	open, err := store.apiVersions.CountInvitations(t.Context(), vault.InvitationQuery{
		Shown: []vault.ShownState{vault.ShownStatePending},
	})
	require.NoError(t, err)
	require.Equal(t, int64(2), open, "the count applies the same rule")

	store.requireListAndCountAgree(t)
}

// The list narrows to one invitation, to one vault and to one kind, before
// the page and the count, under the same shown state.
func TestTheInvitationListNarrowsToAnInvitationAVaultAndAKind(t *testing.T) {
	t.Parallel()

	store := newVersionStore(t, newTestDatabaseOnShared(t))

	accepted := store.acceptedVault(t)
	pending := store.proposal(t, accepted.VaultID, accepted.VaultHash, 1, vault.VersionStatusPending, store.now)
	other := store.acceptedVault(t)
	store.proposal(t, other.VaultID, other.VaultHash, 1, vault.VersionStatusPending, store.now)

	pager := collectionPager(t, []string{"received_at", "expires_at"}, "received_at", true, 10, 1)

	one, err := store.apiVersions.SelectInvitations(t.Context(), pager, vault.InvitationQuery{
		InvitationID: null.From(pending.invitation.InvitationID),
	})
	require.NoError(t, err)
	require.Equal(t, []ids.InvitationID{pending.invitation.InvitationID}, invitationIDs(one))

	first, err := store.apiVersions.SelectInvitations(t.Context(), pager, vault.InvitationQuery{
		InvitationID: null.From(ids.InvitationID(accepted.VaultID)),
	})
	require.NoError(t, err)
	require.Len(t, first, 1)
	require.Equal(t, vault.InvitationKindVault, first[0].Kind, "a first version's invitation has the vault's id")

	ofVault, err := store.apiVersions.SelectInvitations(t.Context(), pager, vault.InvitationQuery{
		VaultID: null.From(accepted.VaultID),
	})
	require.NoError(t, err)
	require.ElementsMatch(t, []ids.InvitationID{ids.InvitationID(accepted.VaultID), pending.invitation.InvitationID},
		invitationIDs(ofVault))

	replacements, err := store.apiVersions.CountInvitations(t.Context(), vault.InvitationQuery{
		VaultID: null.From(accepted.VaultID), Kind: null.From(vault.InvitationKindReplacement),
		Shown: []vault.ShownState{vault.ShownStatePending, vault.ShownStateAccepted},
	})
	require.NoError(t, err)
	require.Equal(t, int64(1), replacements)

	none, err := store.apiVersions.SelectInvitations(t.Context(), pager, vault.InvitationQuery{
		InvitationID: null.From(ids.NewInvitationID()),
	})
	require.NoError(t, err)
	require.Empty(t, none)
}

// The deadline sweep finds every invitation still pending whose deadline has
// come, a joining vault's included, but none in a vault this node gave up its
// seat in: the node signs nothing there, so those are recorded expired with
// no decision instead.
func TestDueInvitationsSkipReplacedVaults(t *testing.T) {
	t.Parallel()

	store := newVersionStore(t, newTestDatabase(t))
	joining := store.joiningVault(t, store.now)
	member := store.acceptedVault(t)
	replaced := store.acceptedVault(t)
	sweep := store.now.Add(2 * time.Hour)

	store.asWorker(t, replaced.VaultID, func(ctx context.Context) error {
		affected, err := store.vaults.SetMembership(ctx, replaced.VaultID, vault.MembershipReplaced, store.now)
		require.Equal(t, int64(1), affected)

		return err
	})

	inJoining := store.newcomerProposal(t, joining, nil, store.now)
	inMember := store.proposal(t, member.VaultID, member.VaultHash, 1, vault.VersionStatusPending, store.now)
	inReplaced := store.proposal(t, replaced.VaultID, replaced.VaultHash, 1, vault.VersionStatusPending, store.now)
	notYet := store.proposal(t, member.VaultID, member.VaultHash, 1, vault.VersionStatusPending, sweep)
	atDeadline := store.proposal(t, member.VaultID, member.VaultHash, 1, vault.VersionStatusPending,
		sweep.Add(-time.Hour))

	lateArrival := store.proposal(t, member.VaultID, member.VaultHash, 1, vault.VersionStatusPending,
		sweep.Add(-90*time.Minute))
	_, err := store.owner.Exec(t.Context(),
		`UPDATE vault_invitations SET received_at = expires_at WHERE vault_hash = $1`, lateArrival.version.VaultHash)
	require.NoError(t, err)

	due, err := store.versions.DueInvitations(t.Context(), sweep, 10)
	require.NoError(t, err)
	require.ElementsMatch(t, []ids.InvitationID{
		inJoining.invitation.InvitationID, inMember.invitation.InvitationID, atDeadline.invitation.InvitationID,
		lateArrival.invitation.InvitationID,
	}, invitationIDsOf(due), "a deadline equal to the sweep instant is due, and so is one received at its deadline")

	var expired int64

	require.NoError(t, store.workerUnit.Do(t.Context(), func(ctx context.Context) error {
		expired, err = store.versions.ExpireUnsignable(ctx, sweep, 10)

		return err
	}))
	require.Equal(t, int64(1), expired)

	unsignable, found, err := store.versions.InvitationByHash(t.Context(), inReplaced.version.VaultHash)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, vault.InvitationStateExpired, unsignable.State)
	require.Nil(t, unsignable.Latest(), "no decision is recorded")

	pendingLater, found, err := store.versions.InvitationByHash(t.Context(), notYet.version.VaultHash)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, vault.InvitationStatePending, pendingLater.State)
}

func invitationIDsOf(invitations []vault.Invitation) []ids.InvitationID {
	result := make([]ids.InvitationID, 0, len(invitations))
	for _, invitation := range invitations {
		result = append(result, invitation.InvitationID)
	}

	return result
}

// A joining vault's first version is not replaced while the node must still
// remember a rejection of its own of a proposal resting on it, by the
// statement itself. Once both that proposal's deadline and the rejection lie
// the retention in the past, the first version is replaced, and the rejected
// proposal goes with its invitation and every lineage entry.
func TestAJoiningRootIsKeptWhileARejectionOnItIsRemembered(t *testing.T) {
	t.Parallel()

	store := newVersionStore(t, newTestDatabaseOnShared(t))
	vaultID := uuid.Must(uuid.NewV7())
	joining := store.joiningVaultOn(t, newSeatedRoot(t, vaultID, store.now.Add(-time.Hour)).entry(t, store.now))
	entry := lineageEntry(joining.VaultID, 1, joining.VaultHash, store.now)
	rejected := store.newcomerProposal(t, joining, []artifacts.LineageEntry{entry}, store.now)
	store.nodeRejects(t, rejected, store.now)

	root := newSeatedRoot(t, vaultID, store.now.Add(-2*time.Hour)).entry(t, store.now)
	require.NotEqual(t, joining.VaultHash, root.Manifest.Hash())

	replace := func(changedAt time.Time) int64 {
		var replaced int64

		store.asWorker(t, joining.VaultID, func(ctx context.Context) error {
			var err error
			replaced, err = store.vaults.ReplaceJoiningRoot(ctx, joining.VaultID, root, changedAt)

			return err
		})

		return replaced
	}

	remembered := rejected.version.ExpiresAt.Add(vault.OwnRejectionRetention - time.Nanosecond)
	require.Zero(t, replace(remembered), "the root a remembered rejection rests on was replaced")
	require.True(t, store.present(t, rejected.version.VaultHash))
	require.True(t, store.present(t, entry.Manifest.Hash()))

	require.Equal(t, int64(1), replace(rejected.version.ExpiresAt.Add(vault.OwnRejectionRetention)))
	require.False(t, store.present(t, rejected.version.VaultHash), "the forgotten rejection was kept")
	require.False(t, store.invitationPresent(t, rejected.version.VaultHash))
	require.False(t, store.present(t, entry.Manifest.Hash()), "a lineage entry of the old first version was kept")
	require.Equal(t, root.Manifest.Hash(), store.reload(t, joining.VaultID).VaultHash)
}

// seatedRoot is a first version that names the seats of two participants,
// whose identity keys are generated at test time so that their acceptances
// verify. Nothing of it outlives the test.
type seatedRoot struct {
	manifest artifacts.VaultManifest
	keys     map[uuid.UUID]identity.PrivateKey
	pubs     map[uuid.UUID]identity.PublicKey
}

func newSeatedRoot(t *testing.T, vaultID uuid.UUID, created time.Time) seatedRoot {
	t.Helper()

	root := seatedRoot{keys: map[uuid.UUID]identity.PrivateKey{}, pubs: map[uuid.UUID]identity.PublicKey{}}
	signers := []uuid.UUID{uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())}
	slices.SortFunc(signers, func(a, b uuid.UUID) int { return bytes.Compare(a[:], b[:]) })

	participants := make([]artifacts.Participant, 0, len(signers))

	for _, signer := range signers {
		pub, priv, err := identity.Generate(rand.Reader)
		require.NoError(t, err)

		root.keys[signer], root.pubs[signer] = priv, pub
		participants = append(participants, artifacts.Participant{
			SignerID: signer, Seat: artifacts.NewSeat(uuid.Must(uuid.NewV7())),
			IdentityKeyFingerprint:   pub.Fingerprint(),
			EncryptionKeyFingerprint: identity.Fingerprint(hashOf("encryption " + signer.String())),
		})
	}

	root.manifest = artifacts.VaultManifest{
		Version: artifacts.VaultManifestVersion2, VaultID: vaultID, Sequence: 0, PreviousVaultHash: "",
		Change: artifacts.ChangeCreated, Participants: participants,
		AccessRule:      accessrule.Rule{Required: signers[:1], Optional: signers[1:], Threshold: 1},
		CreatedAtUnixMs: created.UnixMilli(), ExpiresAtUnixMs: created.Add(time.Hour).UnixMilli(),
	}
	require.NoError(t, root.manifest.Validate())

	return root
}

// entry is the root with an acceptance by every participant, decided at
// decidedAt: two calls with different instants are two valid entries of the
// same root with different bytes.
func (r seatedRoot) entry(t *testing.T, decidedAt time.Time) artifacts.LineageEntry {
	t.Helper()

	entry := artifacts.LineageEntry{Manifest: r.manifest, Acceptances: nil}

	for _, participant := range r.manifest.Participants {
		acceptance, err := artifacts.NewVaultAcceptance(r.keys[participant.SignerID], r.manifest.Hash(),
			participant.SignerID, artifacts.DecisionAccepted, decidedAt.UnixMilli())
		require.NoError(t, err)

		entry.Acceptances = append(entry.Acceptances, artifacts.SignedVaultDecision{
			Acceptance: acceptance, IdentityPublicKey: r.pubs[participant.SignerID],
		})
	}

	require.NoError(t, entry.VerifyAcceptances())

	return entry
}

// acceptedVaultOf is a vault whose first version is root, invited and then
// accepted by its managers through the API.
func (s *versionStore) acceptedVaultOf(t *testing.T, root artifacts.VaultManifest) *vault.Vault {
	t.Helper()

	return s.vaultOf(t, root, vault.StateAccepted)
}

// vaultOf is a vault whose first version is root, invited and then left
// open, decided by its managers through the API (accepted or rejected), or
// expired.
func (s *versionStore) vaultOf(t *testing.T, root artifacts.VaultManifest, state vault.State) *vault.Vault {
	t.Helper()

	value, err := vault.NewVault(vault.Params{
		VaultID: ids.VaultID(root.VaultID), Manifest: root, ExpiresAt: s.now.Add(time.Hour),
	}, s.now.Add(-time.Minute))
	require.NoError(t, err)

	inserted, err := s.vaults.Insert(t.Context(), value)
	require.NoError(t, err)
	require.True(t, inserted)

	if state == vault.StateInvited {
		return s.reload(t, value.VaultID)
	}

	if state == vault.StateExpired {
		_, err = s.owner.Exec(t.Context(), `UPDATE vaults SET state = 'expired' WHERE vault_id = $1`,
			value.VaultID.UUID())
		require.NoError(t, err)

		return s.reload(t, value.VaultID)
	}

	value.State = state
	value.DecidedAt = null.From(s.now)
	value.Acceptance = &vault.StoredAcceptance{
		Source: vault.DecisionSourceManager, ArtifactBytes: []byte("manager acceptance"),
		ArtifactHash: hashOf("manager acceptance " + value.VaultHash), DecidedAt: s.now,
	}
	value.UpdatedAt = s.now

	s.asAPI(t, value.VaultID, func(ctx context.Context) error {
		affected, err := s.apiVaults.UpdateDecision(ctx, value)
		require.Equal(t, int64(1), affected)

		return err
	})

	return s.reload(t, value.VaultID)
}

func (s *versionStore) setRootEntry(t *testing.T, vaultID ids.VaultID, entry artifacts.LineageEntry) error {
	t.Helper()

	var setErr error

	require.NoError(t, s.workerUnit.Do(t.Context(), func(ctx context.Context) error {
		_, _, err := s.vaults.GetLockByVaultID(ctx, vaultID)
		if err != nil {
			return err
		}

		setErr = s.vaults.SetRootEntry(ctx, vaultID, entry, s.now)

		return nil
	}))

	return setErr
}

func (s *versionStore) storedRootEntry(t *testing.T, vaultID ids.VaultID) []byte {
	t.Helper()

	var stored []byte
	require.NoError(t, s.owner.QueryRow(t.Context(),
		`SELECT root_entry_canonical FROM vaults WHERE vault_id = $1`, vaultID.UUID()).Scan(&stored))

	return stored
}

// The acceptances of a first version that names seats are stored with the
// row and read back as the entry they were stored as.
func TestSetRootEntryStoresAVerifiedRoot(t *testing.T) {
	t.Parallel()

	store := newVersionStore(t, newTestDatabaseOnShared(t))
	root := newSeatedRoot(t, uuid.Must(uuid.NewV7()), store.now.Add(-time.Hour))
	accepted := store.acceptedVaultOf(t, root.manifest)
	require.Nil(t, accepted.RootEntry, "an accepted vault holds no acceptances before a lineage brings them")

	entry := root.entry(t, store.now)
	require.NoError(t, store.setRootEntry(t, accepted.VaultID, entry))

	reloaded := store.reload(t, accepted.VaultID)
	require.NotNil(t, reloaded.RootEntry)
	require.Equal(t, entry.Canonical(), reloaded.RootEntry.Canonical())
	require.Equal(t, root.manifest.Hash(), reloaded.RootEntry.Manifest.Hash())
	require.NoError(t, reloaded.RootEntry.VerifyAcceptances())
}

// A lineage brings the acceptances of a first version only into a vault the
// node takes part in: for an invitation still open, rejected or expired the
// call stores nothing and is no error.
func TestSetRootEntryWritesOnlyInAVaultTheNodeTakesPartIn(t *testing.T) {
	t.Parallel()

	store := newVersionStore(t, newTestDatabaseOnShared(t))

	for _, state := range []vault.State{vault.StateInvited, vault.StateRejected, vault.StateExpired} {
		root := newSeatedRoot(t, uuid.Must(uuid.NewV7()), store.now.Add(-time.Hour))
		row := store.vaultOf(t, root.manifest, state)
		require.Equal(t, state, row.State)

		require.NoError(t, store.setRootEntry(t, row.VaultID, root.entry(t, store.now)), state)
		require.Nil(t, store.storedRootEntry(t, row.VaultID), "a root entry was stored for a vault %s", state)
	}

	root := newSeatedRoot(t, uuid.Must(uuid.NewV7()), store.now.Add(-time.Hour))
	row := store.vaultOf(t, root.manifest, vault.StateAccepted)
	entry := root.entry(t, store.now)

	require.NoError(t, store.setRootEntry(t, row.VaultID, entry))
	require.Equal(t, entry.Canonical(), store.storedRootEntry(t, row.VaultID))
}

// A later valid entry of the same root with other bytes leaves the first one
// stored and is no error.
func TestASecondRootEntryIsIgnored(t *testing.T) {
	t.Parallel()

	store := newVersionStore(t, newTestDatabaseOnShared(t))
	root := newSeatedRoot(t, uuid.Must(uuid.NewV7()), store.now.Add(-time.Hour))
	accepted := store.acceptedVaultOf(t, root.manifest)

	first, second := root.entry(t, store.now), root.entry(t, store.now.Add(time.Second))
	require.NotEqual(t, first.Canonical(), second.Canonical())

	require.NoError(t, store.setRootEntry(t, accepted.VaultID, first))
	require.NoError(t, store.setRootEntry(t, accepted.VaultID, second))
	require.NoError(t, store.setRootEntry(t, accepted.VaultID, first))

	require.Equal(t, first.Canonical(), store.storedRootEntry(t, accepted.VaultID))
}

// An entry of another first version is a storage failure and writes
// nothing, as is an entry for a vault with no row, one without acceptances
// and one of another manifest format.
func TestSetRootEntryRefusesAnotherRoot(t *testing.T) {
	t.Parallel()

	store := newVersionStore(t, newTestDatabaseOnShared(t))
	vaultID := uuid.Must(uuid.NewV7())
	root := newSeatedRoot(t, vaultID, store.now.Add(-time.Hour))
	accepted := store.acceptedVaultOf(t, root.manifest)

	other := newSeatedRoot(t, vaultID, store.now.Add(-2*time.Hour))
	err := store.setRootEntry(t, accepted.VaultID, other.entry(t, store.now))
	require.ErrorIs(t, err, errorz.StorageFailure)
	require.Nil(t, store.storedRootEntry(t, accepted.VaultID))

	missing := newSeatedRoot(t, uuid.Must(uuid.NewV7()), store.now.Add(-time.Hour))
	err = store.setRootEntry(t, ids.VaultID(missing.manifest.VaultID), missing.entry(t, store.now))
	require.ErrorIs(t, err, errorz.StorageFailure)

	err = store.setRootEntry(t, accepted.VaultID, artifacts.LineageEntry{Manifest: root.manifest, Acceptances: nil})
	require.ErrorIs(t, err, errorz.StorageFailure)
	require.Nil(t, store.storedRootEntry(t, accepted.VaultID))

	for _, format := range []uint64{0, artifacts.VaultManifestVersion2 - 1, artifacts.VaultManifestVersion2 + 1} {
		claimed := root.entry(t, store.now)
		claimed.Manifest.Version = format

		err = store.setRootEntry(t, accepted.VaultID, claimed)
		require.ErrorIsf(t, err, errorz.StorageFailure, "a root entry of format %d was taken", format)
		require.Nil(t, store.storedRootEntry(t, accepted.VaultID))
	}
}

// A row whose root entry is the first version of another vault is refused
// before anything is written, though the row's hash is the entry's.
func TestARowWithTheRootEntryOfAnotherVaultIsRefused(t *testing.T) {
	t.Parallel()

	store := newVersionStore(t, newTestDatabaseOnShared(t))
	rootVault := uuid.Must(uuid.NewV7())
	entry := newSeatedRoot(t, rootVault, store.now.Add(-time.Hour)).entry(t, store.now)

	row := vault.NewJoining(entry, store.now)
	row.VaultID = ids.VaultID(uuid.Must(uuid.NewV7()))

	err := store.workerUnit.Do(t.Context(), func(ctx context.Context) error {
		_, insertErr := store.vaults.InsertJoining(ctx, row)

		return insertErr
	})
	require.ErrorIs(t, err, errorz.StorageFailure)

	var rows int

	require.NoError(t, store.owner.QueryRow(t.Context(), "SELECT count(*) FROM vaults WHERE vault_id = ANY($1::uuid[])",
		uuidArray(rootVault, row.VaultID.UUID())).Scan(&rows))
	require.Zero(t, rows, "a vault row was stored")
}

// A joining row holds the acceptances of the root it is created with, and
// takes those of the root it replaces it with; a root without acceptances is
// refused and the row keeps the entry it holds.
func TestAJoiningRowKeepsTheEntryOfItsRoot(t *testing.T) {
	t.Parallel()

	store := newVersionStore(t, newTestDatabaseOnShared(t))
	vaultID := uuid.Must(uuid.NewV7())
	root := newSeatedRoot(t, vaultID, store.now.Add(-time.Hour))
	entry := root.entry(t, store.now)

	require.NoError(t, store.workerUnit.Do(t.Context(), func(ctx context.Context) error {
		inserted, err := store.vaults.InsertJoining(ctx, vault.NewJoining(entry, store.now))
		require.True(t, inserted)

		return err
	}))
	require.Equal(t, entry.Canonical(), store.storedRootEntry(t, ids.VaultID(vaultID)))

	replace := func(root artifacts.LineageEntry) {
		t.Helper()

		store.asWorker(t, ids.VaultID(vaultID), func(ctx context.Context) error {
			affected, err := store.vaults.ReplaceJoiningRoot(ctx, ids.VaultID(vaultID), root, store.now)
			require.Equal(t, int64(1), affected)

			return err
		})
	}

	another := newSeatedRoot(t, vaultID, store.now.Add(-2*time.Hour)).entry(t, store.now)
	replace(another)
	reloaded := store.reload(t, ids.VaultID(vaultID))
	require.Equal(t, another.Manifest.Hash(), reloaded.VaultHash)
	require.Equal(t, another.Canonical(), reloaded.RootEntry.Canonical())

	unaccepted := newSeatedRoot(t, vaultID, store.now.Add(-3*time.Hour)).manifest
	err := store.workerUnit.Do(t.Context(), func(ctx context.Context) error {
		_, _, lockErr := store.vaults.GetLockByVaultID(ctx, ids.VaultID(vaultID))
		if lockErr != nil {
			return lockErr
		}

		_, replaceErr := store.vaults.ReplaceJoiningRoot(ctx, ids.VaultID(vaultID),
			artifacts.LineageEntry{Manifest: unaccepted, Acceptances: nil}, store.now)

		return replaceErr
	})
	require.ErrorIs(t, err, errorz.StorageFailure)
	require.Equal(t, another.Canonical(), store.storedRootEntry(t, ids.VaultID(vaultID)))
}
