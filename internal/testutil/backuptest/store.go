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

// The writes below go through the product's own repositories, as the
// database's owner and in one unit each, and leave the rows the product's
// services leave, with these differences, which a test that reads those rows
// must know:
//
//   - no audit event is appended beside any of them;
//   - a kept holder's successor is inserted final directly. The product first
//     stores it pending with a replacement invitation, records its
//     participants as known with origin accepted_proposal when the managers
//     accept, and only then makes it final, so a kept holder here has no
//     invitation and no accepted_proposal rows for the version;
//   - a vault's first version is accepted with a fresh signature of the
//     party's API custodian, made when the node is stored;
//   - a holder of a first version that names seats, stored with StoreNode
//     and moved on with StoreFinalSuccessor, keeps no root entry (the first
//     version with every participant's acceptance): the product stores it
//     from the first lineage it verifies, and the fixture relays none. A
//     newcomer keeps the one its invitation carried, as the product does.
//
// A newcomer's join follows the product's steps: the lineage stored for the
// proposal, the proposal pending with its invitation, the managers'
// acceptance (the newcomer's own one from the entry), the participants known
// from it, and the lineage made final behind the proposal once it verifies.

// storeConnections is the width of the owner's pool a builder writes through.
const storeConnections = 3

// StoreNode writes into db what the node self holds after it took part in
// certified: its identity; the vault row of version, the vault's first version,
// accepted by its managers; the account row active with the certificate's key
// and address; its share sealed by its own material custodian and active; and
// the final certificate with its own acceptance, which is also its acceptance
// row at the certificate's key epoch. db is one node's database:
// a test stores each node in a database of its own.
func StoreNode(t *testing.T, db *pgtest.Database, self Party, version artifacts.VaultManifest, certified *Account) {
	t.Helper()

	instant := now()
	pool := db.Pool(t, pgtest.Owner, storeConnections)
	defer pool.Close()

	handle := postgres.NewHandle(pool)
	vaultID := ids.VaultID(version.VaultID)

	material := sealedMaterial(t, self, certified, instant)
	certificate := storedCertificate(t, self, certified, instant)
	accepted := acceptedVault(t, self, version, instant)

	require.NoError(t, postgres.NewManager(handle).Do(t.Context(), func(ctx context.Context) error {
		storeIdentity(ctx, t, handle, self)
		storeAcceptedVault(ctx, t, handle, accepted)
		storeAccount(ctx, t, handle, vaultID, certified, instant)

		inserted, insertErr := postgres.NewMaterialRepo(handle).Insert(ctx, material)
		require.NoError(t, insertErr)
		require.True(t, inserted)

		inserted, insertErr = postgres.NewCertificateRepo(handle).Insert(ctx, certificate)
		require.NoError(t, insertErr)
		require.True(t, inserted)

		raised, raiseErr := postgres.NewAcceptanceRepo(handle).Raise(ctx, account.Acceptance{
			AccountID: certified.ID, VaultID: vaultID, KeyEpoch: certified.Manifest.KeyEpoch,
			CertificateHash: certificate.CertificateHash, Bytes: certificate.AcceptanceBytes,
			Hash: certificate.AcceptanceHash, AcceptedAt: instant,
		})
		require.NoError(t, raiseErr)
		require.True(t, raised)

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
