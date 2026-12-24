package announcementresponder_test

import (
	"bytes"
	"context"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/chain/evm"
	"github.com/vilna-io/vks-core/protocol"
	"github.com/vilna-io/vks-core/support"
	relayv1 "github.com/vilna-io/vks-proto/vks/relay/v1"

	"github.com/vilna-io/vks-signer/internal/app/auditservice"
	"github.com/vilna-io/vks-signer/internal/app/backupservice"
	"github.com/vilna-io/vks-signer/internal/domain/backup"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	entrypoint "github.com/vilna-io/vks-signer/internal/entrypoints/signer"
	"github.com/vilna-io/vks-signer/internal/infrastructure/hubclient"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/backuptest"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
	"github.com/vilna-io/vks-signer/internal/testutil/relaytest"
	"github.com/vilna-io/vks-signer/internal/transport/announcementresponder"
	workersannouncementresponder "github.com/vilna-io/vks-signer/internal/workers/announcementresponder"
)

// One backup round, end to end: the build's own announcement in the hello,
// the product's backup plane over a real database under the signer process's
// role, the node's own library backend and custodian, and the real gRPC
// adapter against the contract's own relay server. The other two holders are
// in-process parties of the same vault: their recovery keys, copies and
// attestations are genuine artifacts, signed with their own identities.
//
// The hub's side is driven frame by frame: the node announces its recovery
// key at attach; a round start is answered with the node's copy, the copies
// with its attestation; a backup inventory request, which this build does
// not announce, is answered as unsupported and the session goes on; and the
// result leaves the round confirmed.
//
//nolint:paralleltest // shares the process environment with the other database tests here.
func TestABackupRoundRunsThroughASession(t *testing.T) {
	parties := backuptest.NewParties(t, 3)
	self := parties[1]
	version := backuptest.FirstVersion(t, parties, backuptest.AnyTwo(parties))
	certified := backuptest.CertifiedAccount(t, parties, version, certifiedChains())
	vaultID := ids.VaultID(version.VaultID)

	database := pgtest.New(t, migrationsFromHere)
	backuptest.StoreNode(t, database, self, version, &certified)

	announcement, err := entrypoint.ProvideAnnouncement("v1.2.3", entrypoint.ProvideChainSet())
	require.NoError(t, err)

	plane := composedBackupPlane(t, database, self, announcement)

	relay := relaytest.Start(t)

	session := newHarness(t, nil, nil)
	session.pairings.endpoint = relay.Address()
	session.pairings.appear()
	session.expectSession(t)
	session.supervisor = announcementresponder.NewSupervisor(announcementresponder.Dependencies{
		Dialer: entrypoint.NewHubDialer(
			hubclient.NewWithTransport(10*time.Second, endToEndBackends(), relay.Credentials())),
		Pairings:     session.pairings,
		Transactions: &passthroughTransactions{inside: atomic.Int64{}},
		Identity:     announcementresponder.ProvideSessionIdentity(self.Custodian),
		Control:      session.controls,
		MPC:          session.mpc,
		Drain:        session.drain,
		Settings:     session.settings,
		Support:      session.support,
		Backup:       announcementresponder.ProvideBackupSessions(plane),
		Config:       session.config,
		Announcement: announcement,
	}, nil)

	session.start(t)
	relay.AwaitConnection(t)

	hello := relay.ReceiveHello(t)
	require.NoError(t, relaytest.VerifySignerHello(hello, self.Identity.IdentityPublicKey))
	require.Contains(t, hello.GetCapabilities(), string(support.AccountBackupV1))
	require.NotContains(t, hello.GetCapabilities(), string(support.AccountRestoreV1))

	relay.Send(t, relaytest.HubHelloFrame(session.hub.hello(self.ID, hello.GetHubNonce()).sign(t)))
	session.awaitStatus(t, announcementresponder.StatusConnected)

	// The key pass at attach issues the node's recovery key of the vault and
	// announces it in the session.
	announced := awaitSignerFrame(t, relay, (*relayv1.SignerFrame).HasRecoveryKeyAnnouncement).
		GetRecoveryKeyAnnouncement()
	ownKey := pairing.SignedArtifact{
		Canonical: announced.GetCanonical(), IdentitySignature: announced.GetIdentitySignature(),
	}
	requireOwnRecoveryKey(t, ownKey, self, vaultID)

	// The start: every holder's newest announcement, the node's own among
	// them, under the vault's current version.
	keys := make([]pairing.SignedArtifact, 0, len(parties))

	for _, party := range parties {
		if party.ID == self.ID {
			keys = append(keys, ownKey)

			continue
		}

		keys = append(keys, backuptest.Announce(t, party, vaultID, 1, []uint64{1}, recoveryPublicKey(t, party),
			time.Now()))
	}

	start := pairing.BackupFrame{
		Class: pairing.BackupClassRoundStart, AccountID: certified.ID,
		RoundID: ids.RoundID(uuid.Must(uuid.NewV7())), VaultHash: version.Hash(), RecoveryKeys: keys,
	}
	keySet := recoveryKeySet(t, version, parties, keys)

	relay.Send(t, relaytest.BackupRoundStartFrame(start, time.Now().Add(time.Hour)))

	published := awaitSignerFrame(t, relay, (*relayv1.SignerFrame).HasShareBackup).GetShareBackup()
	ownCopy := pairing.SignedArtifact{
		Canonical: published.GetCanonical(), IdentitySignature: published.GetIdentitySignature(),
	}
	requireOwnCopy(t, ownCopy, self, start, keySet)

	// The copies: each holder's own, the node's as it published it.
	copies := make([]pairing.SignedArtifact, 0, len(parties))

	for _, party := range parties {
		if party.ID == self.ID {
			copies = append(copies, ownCopy)

			continue
		}

		copies = append(copies, holderCopy(t, party, version, certified, keySet, start.RoundID))
	}

	relay.Send(t, relaytest.ShareBackupsFrame(pairing.BackupFrame{
		Class: pairing.BackupClassShareBackups, AccountID: certified.ID, RoundID: start.RoundID,
		VaultHash: start.VaultHash, Backups: copies,
	}))

	attested := awaitSignerFrame(t, relay, (*relayv1.SignerFrame).HasBackupAttestation).GetBackupAttestation()
	refs := requireOwnAttestation(t, attested, self, start, keySet, copies)

	// This build does not announce backup inventories: the request is
	// answered as unsupported, and the same session takes the result next.
	relay.Send(t, relaytest.BackupInventoryRequestFrame(vaultID))
	awaitUnsupportedOnTheWire(t, relay, 1)
	requireSameSession(t, relay, session)

	attestations := make([]pairing.SignedBackupAttestation, 0, len(parties))

	for _, party := range parties {
		if party.ID == self.ID {
			attestations = append(attestations, pairing.SignedBackupAttestation{
				Canonical: attested.GetCanonical(), IdentitySignature: attested.GetIdentitySignature(),
				IdentityPublicKey: bytes.Clone(self.Identity.IdentityPublicKey),
			})

			continue
		}

		attestations = append(attestations, holderAttestation(t, party, version, start, keySet, refs))
	}

	relay.Send(t, relaytest.BackupRoundResultFrame(pairing.BackupFrame{
		Class: pairing.BackupClassRoundResult, AccountID: certified.ID, RoundID: start.RoundID,
		VaultHash: start.VaultHash, VaultID: vaultID, KeySetHash: keySet.Hash(), Attestations: attestations,
	}))

	owner := postgres.NewHandle(database.Pool(t))

	require.Eventually(t, func() bool {
		round, found, readErr := storedRound(t.Context(), owner, certified.ID, start.RoundID)

		return readErr == nil && found && round.State == backup.RoundStateConfirmed
	}, patience, tick/2, "the result never left the round confirmed")

	round, _, err := storedRound(t.Context(), owner, certified.ID, start.RoundID)
	require.NoError(t, err)
	require.Equal(t, keySet.Hash(), round.KeySet.Hash())
	require.Equal(t, start.VaultHash, round.VaultHash)

	requireSameSession(t, relay, session)
	require.NoError(t, session.stop(t))
}

// certifiedChains is the set the fixture's EVM account is certified under.
//
//nolint:exhaustive // the fixture's account names one format, so the set carries exactly its family.
func certifiedChains() chain.Set { return chain.Set{protocol.FamilyEVM: evm.Family{}} }

// composedBackupPlane is the backup plane as the signer process composes it,
// through the entrypoint's own providers, over database under the signer
// process's role, with self's backend and custodian.
func composedBackupPlane(
	t *testing.T, database *pgtest.Database, self backuptest.Party, announcement pairing.Announcement,
) *workersannouncementresponder.BackupPlane {
	t.Helper()

	handle := workerHandle(t, database)
	manager := postgres.NewManager(handle)
	vaults := postgres.NewVaultRepo(handle)
	versions := postgres.NewVaultVersionRepo(handle)
	recoveryKeys := postgres.NewRecoveryKeyRepo(handle)
	library := entrypoint.ProvideBackupLibrary(self.Backend)
	custody := entrypoint.ProvideBackupCustody(self.Custodian)
	auditChain := auditservice.NewChain(postgres.NewAuditEventRepo(handle), self.Custodian)
	now := func() time.Time { return time.Now().UTC() }

	keys, err := backupservice.NewKeys(entrypoint.ProvideKeysParams(
		manager, vaults, versions, recoveryKeys, library, custody, self.Custodian, auditChain, now))
	require.NoError(t, err)

	accounts := entrypoint.ProvideBackupAccounts(
		postgres.NewAccountRepo(handle), postgres.NewMaterialRepo(handle), postgres.NewCertificateRepo(handle))

	rounds, err := backupservice.NewRounds(entrypoint.ProvideRoundsParams(
		manager, vaults, versions, recoveryKeys, postgres.NewBackupRepo(handle), accounts, library, custody,
		self.Custodian, auditChain, entrypoint.ProvideChainSet(), now))
	require.NoError(t, err)

	return workersannouncementresponder.NewBackupPlane(entrypoint.ProvideBackupPlaneParams(rounds, keys, announcement))
}

// workerHandle is database under the signer process's own role.
func workerHandle(t *testing.T, database *pgtest.Database) postgres.Handle {
	t.Helper()

	dsn, err := url.Parse(database.DSN)
	require.NoError(t, err)
	dsn.User = url.UserPassword("signer_dev_worker", "signer_dev_worker")

	config, err := pgxpool.ParseConfig(dsn.String())
	require.NoError(t, err)
	config.MaxConns = 4

	pool, err := pgxpool.NewWithConfig(t.Context(), config)
	require.NoError(t, err)
	t.Cleanup(pool.Close)

	return postgres.NewHandle(pool)
}

// awaitSignerFrame reads what the signer sent, heartbeats and all, until a
// frame that has the payload arrives.
func awaitSignerFrame(
	t *testing.T, relay *relaytest.Relay, has func(*relayv1.SignerFrame) bool,
) *relayv1.SignerFrame {
	t.Helper()

	deadline := time.Now().Add(4 * patience)

	for time.Now().Before(deadline) {
		frame := relay.Receive(t)
		if has(frame) {
			return frame
		}
	}

	t.Fatal("the signer never sent the frame awaited")

	return nil
}

// recoveryPublicKey is a fresh recovery public key of party's library; the
// private half is zeroed at once.
func recoveryPublicKey(t *testing.T, party backuptest.Party) []byte {
	t.Helper()

	public, private, err := party.Backend.GenerateRecoveryKey(t.Context())
	require.NoError(t, err)
	private.Zero()

	return public
}

// recoveryKeySet is the set a holder builds from keys under version, built
// here the same way.
func recoveryKeySet(
	t *testing.T, version artifacts.VaultManifest, parties []backuptest.Party, keys []pairing.SignedArtifact,
) artifacts.RecoveryKeySet {
	t.Helper()

	attributed := make([]artifacts.AttributedRecoveryKey, 0, len(keys))

	for _, signed := range keys {
		key, err := artifacts.DecodeRecoveryKey(signed.Canonical)
		require.NoError(t, err)

		key.IdentitySignature = signed.IdentitySignature

		index := slices.IndexFunc(parties, func(p backuptest.Party) bool { return p.ID.UUID() == key.SignerID })
		require.GreaterOrEqual(t, index, 0)

		attributed = append(attributed, artifacts.AttributedRecoveryKey{
			Key: key, IdentityPublicKey: parties[index].Identity.IdentityPublicKey,
		})
	}

	set, err := artifacts.NewRecoveryKeySet(version, attributed)
	require.NoError(t, err)

	return *set
}

// holderCopy is party's own copy of its share of certified for the round,
// encrypted to keySet on party's own backend and signed by party.
func holderCopy(
	t *testing.T, party backuptest.Party, version artifacts.VaultManifest, certified backuptest.Account,
	keySet artifacts.RecoveryKeySet, roundID ids.RoundID,
) pairing.SignedArtifact {
	t.Helper()

	seat, seated := version.SeatOf(party.ID.UUID())
	require.True(t, seated)

	label, err := artifacts.BackupLabel(version.VaultID, certified.ID.UUID(), seat, version.Hash(), keySet.Hash())
	require.NoError(t, err)

	encrypted, err := party.Backend.EncryptShare(t.Context(), mpc.EncryptShareRequest{
		Leaves: mpc.BackupLeaves{Version: version, KeySet: keySet}, Label: label,
	}, certified.Shares[party.ID])
	require.NoError(t, err)

	signed, err := party.Custodian.SignShareBackup(t.Context(), artifacts.ShareBackup{
		Version: 0, VaultID: version.VaultID, AccountID: certified.ID.UUID(), Seat: seat,
		SignerID: party.ID.UUID(), VaultHash: version.Hash(), KeySetHash: keySet.Hash(), RoundID: roundID.UUID(),
		OwnPublicShare: encrypted.OwnPublicShare, PublicShare: encrypted.PublicShare,
		Ciphertext: encrypted.Ciphertext, CreatedAtUnixMs: time.Now().UnixMilli(), IdentitySignature: nil,
	})
	require.NoError(t, err)

	return pairing.SignedArtifact{Canonical: signed.Canonical, IdentitySignature: signed.IdentitySignature}
}

// holderAttestation is party's own signed attestation of the round listing
// refs, paired with party's identity key.
func holderAttestation(
	t *testing.T, party backuptest.Party, version artifacts.VaultManifest, start pairing.BackupFrame,
	keySet artifacts.RecoveryKeySet, refs []artifacts.BackupRef,
) pairing.SignedBackupAttestation {
	t.Helper()

	signed, err := party.Custodian.SignBackupAttestation(t.Context(), artifacts.BackupAttestation{
		Version: 0, VaultID: version.VaultID, AccountID: start.AccountID.UUID(), VaultHash: start.VaultHash,
		KeySetHash: keySet.Hash(), RoundID: start.RoundID.UUID(), SignerID: party.ID.UUID(),
		Backups: refs, CreatedAtUnixMs: time.Now().UnixMilli(), IdentitySignature: nil,
	})
	require.NoError(t, err)

	return pairing.SignedBackupAttestation{
		Canonical: signed.Canonical, IdentitySignature: signed.IdentitySignature,
		IdentityPublicKey: bytes.Clone(party.Identity.IdentityPublicKey),
	}
}

// requireOwnRecoveryKey checks that signed is the node's first recovery key
// of the vault, signed with its identity.
func requireOwnRecoveryKey(t *testing.T, signed pairing.SignedArtifact, self backuptest.Party, vaultID ids.VaultID) {
	t.Helper()

	key, err := artifacts.DecodeRecoveryKey(signed.Canonical)
	require.NoError(t, err)

	key.IdentitySignature = signed.IdentitySignature
	require.NoError(t, key.Verify(self.Identity.IdentityPublicKey))
	require.Equal(t, vaultID.UUID(), key.VaultID)
	require.Equal(t, self.ID.UUID(), key.SignerID)
	require.Equal(t, uint64(1), key.Issue)
}

// requireOwnCopy checks that signed is the node's copy of its own seat for
// the round start names, under keySet, signed with its identity.
func requireOwnCopy(
	t *testing.T, signed pairing.SignedArtifact, self backuptest.Party, start pairing.BackupFrame,
	keySet artifacts.RecoveryKeySet,
) {
	t.Helper()

	copied, err := artifacts.DecodeShareBackup(signed.Canonical)
	require.NoError(t, err)

	copied.IdentitySignature = signed.IdentitySignature
	require.NoError(t, copied.Verify(self.Identity.IdentityPublicKey))
	require.Equal(t, self.ID.UUID(), copied.SignerID)
	require.Equal(t, start.AccountID.UUID(), copied.AccountID)
	require.Equal(t, start.RoundID.UUID(), copied.RoundID)
	require.Equal(t, start.VaultHash, copied.VaultHash)
	require.Equal(t, keySet.Hash(), copied.KeySetHash)
	require.NotEmpty(t, copied.Ciphertext)
}

// requireOwnAttestation checks that wire is the node's attestation of the
// round listing every copy of copies, signed with its identity, and returns
// the list.
func requireOwnAttestation(
	t *testing.T, wire *relayv1.BackupAttestation, self backuptest.Party, start pairing.BackupFrame,
	keySet artifacts.RecoveryKeySet, copies []pairing.SignedArtifact,
) []artifacts.BackupRef {
	t.Helper()

	attestation, err := artifacts.DecodeBackupAttestation(wire.GetCanonical())
	require.NoError(t, err)

	attestation.IdentitySignature = wire.GetIdentitySignature()
	require.NoError(t, attestation.Verify(self.Identity.IdentityPublicKey))
	require.Equal(t, self.ID.UUID(), attestation.SignerID)
	require.Equal(t, start.RoundID.UUID(), attestation.RoundID)
	require.Equal(t, keySet.Hash(), attestation.KeySetHash)

	want := make([]artifacts.BackupRef, 0, len(copies))

	for _, signed := range copies {
		copied, decodeErr := artifacts.DecodeShareBackup(signed.Canonical)
		require.NoError(t, decodeErr)

		want = append(want, artifacts.BackupRef{Seat: copied.Seat, BackupHash: copied.Hash()})
	}

	slices.SortFunc(want, func(a, b artifacts.BackupRef) int { return strings.Compare(a.Seat, b.Seat) })
	require.Equal(t, want, attestation.Backups, "the node did not attest every holder's copy")

	return attestation.Backups
}

// storedRound is the round as the node's database holds it, read as its
// owner.
func storedRound(
	ctx context.Context, owner postgres.Handle, accountID ids.AccountID, roundID ids.RoundID,
) (backup.Round, bool, error) {
	var (
		round backup.Round
		found bool
	)

	err := postgres.NewManager(owner).DoConsistentRead(ctx, func(ctx context.Context) error {
		var readErr error

		round, found, readErr = postgres.NewBackupRepo(owner).Round(ctx, accountID, roundID)

		return readErr
	})

	return round, found, err
}
