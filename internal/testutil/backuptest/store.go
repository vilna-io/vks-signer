package backuptest

import (
	"context"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
)

// The writes below are the ones the product's own services make, through the
// same repositories, as the database's owner and in one unit each. They skip
// the audit events those services append beside them: a test about backups
// reads the rows, and the audit chain's own suites cover the events.

// StoreNode writes into db what the node self holds after it took part in
// certified: its identity; the vault row of version, the vault's first version,
// accepted by its managers; the account row active with the certificate's key
// and address; its share sealed by its own material custodian and active; and
// the final certificate with its own acceptance. db is one node's database:
// a test stores each node in a database of its own.
func StoreNode(t *testing.T, db *pgtest.Database, self Party, version artifacts.VaultManifest, certified *Account) {
	t.Helper()

	instant := now()
	handle := postgres.NewHandle(db.Pool(t))
	vaultID := ids.VaultID(version.VaultID)

	bundle, found, err := self.identities.Get(t.Context())
	require.NoError(t, err)
	require.True(t, found)

	material := sealedMaterial(t, self, certified, instant)
	certificate := storedCertificate(t, self, certified, instant)
	accepted := acceptedVault(t, self, version, instant)

	require.NoError(t, postgres.NewManager(handle).Do(t.Context(), func(ctx context.Context) error {
		inserted, insertErr := postgres.NewIdentityRepo(handle).Insert(ctx, bundle)
		require.NoError(t, insertErr)
		require.True(t, inserted, "the database already holds a node")

		storeAcceptedVault(ctx, t, handle, accepted)
		storeAccount(ctx, t, handle, vaultID, certified, instant)

		inserted, insertErr = postgres.NewMaterialRepo(handle).Insert(ctx, material)
		require.NoError(t, insertErr)
		require.True(t, inserted)

		inserted, insertErr = postgres.NewCertificateRepo(handle).Insert(ctx, certificate)
		require.NoError(t, insertErr)
		require.True(t, inserted)

		activate(ctx, t, handle, certified, material, instant)

		return nil
	}))
}

// sealedMaterial is self's share sealed under its own material custodian,
// the row the key generation stores.
func sealedMaterial(t *testing.T, self Party, stored *Account, instant time.Time) *account.Material {
	t.Helper()

	share, held := stored.Shares[self.ID]
	require.True(t, held, "party %s holds no share of the account", self.ID)

	block := stored.Manifest.Protocol
	sealed, err := self.Custodian.Material().Seal(t.Context(), domainsigner.MaterialBinding{
		AccountID: stored.ID, KeyEpoch: stored.Manifest.KeyEpoch,
		Suite: block.Suite, BackendVersion: block.BackendVersion,
	}, share)
	require.NoError(t, err)

	sealedBytes := sealed.Encode()

	material, err := account.NewMaterial(account.MaterialParams{
		AccountID:      stored.ID,
		KeyEpoch:       int64(stored.Manifest.KeyEpoch),
		PublicKey:      stored.Certificate.PublicKey,
		Suite:          stored.Manifest.Protocol.Suite,
		BackendVersion: stored.Manifest.Protocol.BackendVersion,
		SealedBytes:    sealedBytes,
		SealedHash:     artifact.Hash(sealedBytes),
	}, instant)
	require.NoError(t, err)

	return material
}

// storedCertificate is the certificate row: its canonical bytes and hash,
// and self's own acceptance of it as the stored signed pair.
func storedCertificate(t *testing.T, self Party, stored *Account, instant time.Time) *account.Certificate {
	t.Helper()

	var own *artifacts.CertificateAcceptance

	for _, acceptance := range stored.Certificate.Acceptances {
		if acceptance.SignerID == self.ID.UUID() {
			own = acceptance
		}
	}

	require.NotNil(t, own, "party %s did not accept the certificate", self.ID)

	acceptance := artifact.Signed{Canonical: own.Canonical(), IdentitySignature: own.IdentitySignature}.Encode()

	return &account.Certificate{
		AccountID:        stored.ID,
		KeyEpoch:         int64(stored.Manifest.KeyEpoch),
		CertificateBytes: stored.Certificate.Canonical(),
		CertificateHash:  stored.Certificate.Hash(),
		AcceptanceBytes:  acceptance,
		AcceptanceHash:   artifact.Hash(acceptance),
		CreatedAt:        instant,
		UpdatedAt:        instant,
	}
}

// acceptedVault is the vault row of version with self's managers' signed
// acceptance on it.
func acceptedVault(t *testing.T, self Party, version artifacts.VaultManifest, instant time.Time) *vault.Vault {
	t.Helper()

	row, err := vault.NewVault(vault.Params{
		VaultID: ids.VaultID(version.VaultID), Manifest: version,
		ExpiresAt: time.UnixMilli(version.ExpiresAtUnixMs).UTC(),
	}, instant)
	require.NoError(t, err)

	decision := vaultAcceptance(t, self, version.Hash(), instant.UnixMilli()).Acceptance
	signed := artifact.Signed{Canonical: decision.Canonical(), IdentitySignature: decision.IdentitySignature}.Encode()

	require.NoError(t, row.Accept(&vault.StoredAcceptance{
		Source: vault.DecisionSourceManager, ArtifactBytes: signed,
		ArtifactHash: artifact.Hash(signed), DecidedAt: instant,
	}, instant))

	return row
}

func storeAcceptedVault(ctx context.Context, t *testing.T, handle postgres.Handle, accepted *vault.Vault) {
	t.Helper()

	vaults := postgres.NewVaultRepo(handle)

	invited := accepted.Clone()
	invited.State = vault.StateInvited
	invited.Acceptance = nil
	invited.DecidedAt = null.Null[time.Time]{}

	inserted, err := vaults.Insert(ctx, invited)
	require.NoError(t, err)
	require.True(t, inserted, "the database already holds the vault")

	_, found, err := vaults.GetLockByVaultID(ctx, accepted.VaultID)
	require.NoError(t, err)
	require.True(t, found)

	affected, err := vaults.UpdateDecision(ctx, accepted)
	require.NoError(t, err)
	require.Equal(t, int64(1), affected)
}

func storeAccount(
	ctx context.Context, t *testing.T, handle postgres.Handle, vaultID ids.VaultID, stored *Account, instant time.Time,
) {
	t.Helper()

	row, err := account.NewAccount(vaultID, stored.Manifest, instant)
	require.NoError(t, err)

	epoch, err := account.NewEpoch(row.AccountID, row.KeyEpoch, instant)
	require.NoError(t, err)

	created, vaultHeld, err := postgres.NewAccountRepo(handle).Create(ctx, row, epoch)
	require.NoError(t, err)
	require.False(t, vaultHeld)
	require.True(t, created, "the database already holds the account")
}

// activate moves the share, the epoch and the account to active, as the
// final certificate's activation does.
func activate(
	ctx context.Context, t *testing.T, handle postgres.Handle, stored *Account, material *account.Material,
	instant time.Time,
) {
	t.Helper()

	require.NoError(t, material.Activate(instant))

	affected, err := postgres.NewMaterialRepo(handle).UpdateState(ctx, material)
	require.NoError(t, err)
	require.Equal(t, int64(1), affected)

	epochs := postgres.NewEpochRepo(handle)

	epoch, found, err := epochs.GetLockByAccountIDAndKeyEpoch(ctx, stored.ID, material.KeyEpoch)
	require.NoError(t, err)
	require.True(t, found)

	_, err = epoch.Advance(account.EpochStateActive, instant)
	require.NoError(t, err)

	affected, err = epochs.UpdateState(ctx, epoch)
	require.NoError(t, err)
	require.Equal(t, int64(1), affected)

	accounts := postgres.NewAccountRepo(handle)

	row, found, err := accounts.GetLockByAccountID(ctx, stored.ID)
	require.NoError(t, err)
	require.True(t, found)

	require.NoError(t, row.Activate(material.KeyEpoch, stored.Certificate.Hash(), stored.Certificate.Address,
		stored.Certificate.PublicKey, instant))

	affected, err = accounts.UpdateProjection(ctx, row)
	require.NoError(t, err)
	require.Equal(t, int64(1), affected)
}

// StoreFinalSuccessor stores entry as self's final version of its vault, as
// the node stores a version every participant accepted. A node that holds the
// version before it (StoreNode, or an earlier StoreFinalSuccessor) moves its
// chain one version deeper onto it. A newcomer, which holds nothing of the
// vault in db yet, stores the vault as joined at entry, rooted at the version
// entry follows, with its managers' acceptance of the invitation; it must be
// the newcomer Successor made entry for, and that version must be the
// vault's first.
func StoreFinalSuccessor(t *testing.T, db *pgtest.Database, self Party, entry artifacts.LineageEntry) {
	t.Helper()

	instant := now()
	handle := postgres.NewHandle(db.Pool(t))
	vaultID := ids.VaultID(entry.Manifest.VaultID)
	versions := postgres.NewVaultVersionRepo(handle)

	require.NoError(t, postgres.NewManager(handle).Do(t.Context(), func(ctx context.Context) error {
		row, held, err := postgres.NewVaultRepo(handle).GetLockByVaultID(ctx, vaultID)
		require.NoError(t, err)

		var (
			previous artifacts.VaultManifest
			roots    []artifacts.VaultManifest
		)

		if held {
			current, onChain, currentErr := versions.CurrentFinal(ctx, vaultID)
			require.NoError(t, currentErr)
			require.True(t, onChain, "the node's chain of the vault reaches no final version")
			require.Equal(t, current.VaultHash, entry.Manifest.PreviousVaultHash,
				"the version does not follow the node's current final version")

			previous = current.Manifest

			advance(ctx, t, handle, row, entry, instant)
		} else {
			previous = join(ctx, t, handle, self, entry, instant)
			roots = []artifacts.VaultManifest{previous}
		}

		recordParticipants(ctx, t, versions, vaultID, previous, entry, roots, instant)

		return nil
	}))
}

// advance stores entry final and moves the node's chain onto it.
func advance(
	ctx context.Context, t *testing.T, handle postgres.Handle, row *vault.Vault, entry artifacts.LineageEntry,
	instant time.Time,
) {
	t.Helper()

	require.NoError(t, postgres.NewVaultVersionRepo(handle).InsertVersion(ctx,
		versionOf(entry, vault.VersionStatusFinal, instant)))

	affected, err := postgres.NewVaultRepo(handle).AdvanceFinal(ctx, row.VaultID, entry.Manifest.Sequence, instant)
	require.NoError(t, err)
	require.Equal(t, int64(1), affected, "the node's chain did not move onto the version")
}

// join stores the vault as a newcomer joins it: the row joining at the root,
// the version invited and accepted by the node's managers, then final, and
// the row joined at its depth. It returns the root.
func join(
	ctx context.Context,
	t *testing.T,
	handle postgres.Handle,
	self Party,
	entry artifacts.LineageEntry,
	instant time.Time,
) artifacts.VaultManifest {
	t.Helper()

	hash := entry.Manifest.Hash()

	root, shown := self.lineages.previousOf(hash)
	require.True(t, shown, "party %s was not invited to the version", self.ID)
	require.Equal(t, artifacts.VaultManifestVersion1, root.Version,
		"the fixture joins a newcomer from the vault's first version only")

	vaults := postgres.NewVaultRepo(handle)
	versions := postgres.NewVaultVersionRepo(handle)

	inserted, err := vaults.InsertJoining(ctx, vault.NewJoining(root, instant))
	require.NoError(t, err)
	require.True(t, inserted)

	require.NoError(t, versions.InsertVersion(ctx, versionOf(entry, vault.VersionStatusPending, instant)))

	invitation := vault.Invitation{
		InvitationID: ids.NewInvitationID(), VaultID: ids.VaultID(root.VaultID), VaultHash: hash,
		Kind: vault.InvitationKindReplacement, State: vault.InvitationStatePending,
		Manager: nil, NodeRejection: nil, Revocation: nil,
		ExpiredAt: null.Null[time.Time]{}, ExpiryNotice: nil,
		ExpiresAt:  time.UnixMilli(entry.Manifest.ExpiresAtUnixMs).UTC(),
		ReceivedAt: instant, CreatedAt: instant, UpdatedAt: instant,
	}
	require.NoError(t, versions.InsertInvitation(ctx, invitation))

	decision := vaultAcceptance(t, self, hash, instant.UnixMilli()).Acceptance
	signed := artifact.Signed{Canonical: decision.Canonical(), IdentitySignature: decision.IdentitySignature}.Encode()
	invitation.State = vault.InvitationStateAccepted
	invitation.Manager = &vault.StoredAcceptance{
		Source: vault.DecisionSourceManager, ArtifactBytes: signed,
		ArtifactHash: artifact.Hash(signed), DecidedAt: instant,
	}

	affected, err := versions.SetManagerDecision(ctx, invitation)
	require.NoError(t, err)
	require.Equal(t, int64(1), affected)

	affected, err = versions.SetVersionStatus(ctx, invitation.VaultID, hash, vault.VersionStatusFinal,
		null.Null[vault.WithdrawalCause]{}, &entry, instant)
	require.NoError(t, err)
	require.Equal(t, int64(1), affected)

	affected, err = vaults.JoinChain(ctx, invitation.VaultID, entry.Manifest.Sequence, instant)
	require.NoError(t, err)
	require.Equal(t, int64(1), affected, "the vault did not join the node's chain")

	return root
}

// recordParticipants records what the version's becoming final makes known:
// its participants, those of the roots a newcomer joined through, and the
// holders it removed.
func recordParticipants(
	ctx context.Context,
	t *testing.T,
	versions *postgres.VaultVersionRepo,
	vaultID ids.VaultID,
	previous artifacts.VaultManifest,
	entry artifacts.LineageEntry,
	roots []artifacts.VaultManifest,
	instant time.Time,
) {
	t.Helper()

	known := make([]vault.KnownParticipant, 0, (len(roots)+1)*len(entry.Manifest.Participants))
	for _, root := range roots {
		known = append(known, knownFrom(root)...)
	}

	known = append(known, knownFrom(entry.Manifest)...)

	require.NoError(t, versions.AddKnown(ctx, vaultID, known, instant))

	removed := make([]vault.RemovedParticipant, 0, 1)
	for _, holder := range vault.RemovedBy(previous, entry.Manifest) {
		removed = append(removed, vault.RemovedParticipant{
			SignerID: ids.SignerID(holder.SignerID), IdentityFingerprint: holder.IdentityKeyFingerprint,
			EncryptionFingerprint: holder.EncryptionKeyFingerprint, RemovedByVaultHash: entry.Manifest.Hash(),
		})
	}

	require.NoError(t, versions.AddRemoved(ctx, vaultID, removed, instant))
}

func knownFrom(version artifacts.VaultManifest) []vault.KnownParticipant {
	known := make([]vault.KnownParticipant, 0, len(version.Participants))

	for _, participant := range version.Participants {
		seat, _ := version.SeatOf(participant.SignerID)
		known = append(known, vault.KnownParticipant{
			SignerID: ids.SignerID(participant.SignerID), IdentityFingerprint: participant.IdentityKeyFingerprint,
			EncryptionFingerprint: participant.EncryptionKeyFingerprint, Seat: seat,
			Origin: vault.KnownOriginChain, SourceVaultHash: version.Hash(), PreviousVaultHash: "",
		})
	}

	return known
}

func versionOf(entry artifacts.LineageEntry, status vault.VersionStatus, instant time.Time) vault.Version {
	manifest := entry.Manifest

	stored := vault.Version{
		VaultID: ids.VaultID(manifest.VaultID), VaultHash: manifest.Hash(), Sequence: manifest.Sequence,
		PreviousVaultHash: manifest.PreviousVaultHash, Manifest: manifest, Status: status,
		BoundTo: "", Entry: nil, WithdrawalCause: null.Null[vault.WithdrawalCause]{},
		ExpiresAt: time.UnixMilli(manifest.ExpiresAtUnixMs).UTC(), ReceivedAt: instant, StatusAt: instant,
	}

	if status == vault.VersionStatusFinal {
		stored.Entry = &entry
	}

	return stored
}
