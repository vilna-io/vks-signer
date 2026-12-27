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
	"github.com/vilna-io/vks-signer/internal/app/transferservice"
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
// with its attestation; a backup inventory request of the account is
// answered with the copies the node attested, and one of an account the node
// holds no copy of with an empty list; and the result leaves the round
// confirmed.
//
// The vault and the account are the shape the product makes them in: a
// first version that names seats, a certificate of the second layout.
//
//nolint:paralleltest // shares the process environment with the other database tests here.
func TestABackupRoundRunsThroughASession(t *testing.T) {
	parties := backuptest.NewParties(t, 3)
	version := backuptest.FirstVersionV2(t, parties, backuptest.AnyTwo(parties))

	backupRoundThroughASession(t, parties, version,
		backuptest.CertifiedAccount(t, parties, version, certifiedChains()))
}

// The same round for an account an earlier build made: a first-layout
// first version and a first-layout certificate, as such a node stored them.
//
//nolint:paralleltest // shares the process environment with the other database tests here.
func TestABackupRoundOfAnEarlierBuildsAccountRunsThroughASession(t *testing.T) {
	parties := backuptest.NewParties(t, 3)
	version := backuptest.FirstVersion(t, parties, backuptest.AnyTwo(parties))

	backupRoundThroughASession(t, parties, version,
		backuptest.CertifiedAccountV1(t, parties, version, certifiedChains()))
}

// backupRoundThroughASession runs one round of certified, an account of
// version, through a session of parties[1], the other parties holding the
// vault with it.
func backupRoundThroughASession(
	t *testing.T, parties []backuptest.Party, version artifacts.VaultManifest, certified backuptest.Account,
) {
	t.Helper()

	self := parties[1]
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
	require.Contains(t, hello.GetCapabilities(), string(support.AccountRestoreV1))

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

		publicKey := backuptest.RecoveryPublicKey(t, party)
		keys = append(keys, backuptest.Announce(t, party, vaultID, 1, []uint64{1}, publicKey, time.Now()))
	}

	start := pairing.BackupFrame{
		Class: pairing.BackupClassRoundStart, AccountID: certified.ID,
		RoundID: ids.RoundID(uuid.Must(uuid.NewV7())), VaultHash: version.Hash(), RecoveryKeys: keys,
	}
	keySet := backuptest.KeySet(t, version, parties, keys)

	relay.Send(t, relaytest.BackupRoundStartFrame(start, time.Now().Add(time.Hour)))

	published := awaitSignerFrame(t, relay, (*relayv1.SignerFrame).HasShareBackup).GetShareBackup()
	ownCopy := pairing.SignedArtifact{
		Canonical: published.GetCanonical(), IdentitySignature: published.GetIdentitySignature(),
	}
	requireOwnCopy(t, ownCopy, parties, self, version, certified, start, keySet)

	// The copies: each holder's own, the node's as it published it.
	copies := make([]pairing.SignedArtifact, 0, len(parties))

	for _, party := range parties {
		if party.ID == self.ID {
			copies = append(copies, ownCopy)

			continue
		}

		copies = append(copies, backuptest.ShareCopy(t, party, backuptest.CopyMaking{
			Version: version, VaultHash: start.VaultHash, KeySet: keySet, Account: certified, RoundID: start.RoundID,
			Seat: "", Share: nil, LabelSeat: "", Change: nil, CreatedAt: time.Now(),
		}))
	}

	relay.Send(t, relaytest.ShareBackupsFrame(pairing.BackupFrame{
		Class: pairing.BackupClassShareBackups, AccountID: certified.ID, RoundID: start.RoundID,
		VaultHash: start.VaultHash, Backups: copies,
	}))

	attested := awaitSignerFrame(t, relay, (*relayv1.SignerFrame).HasBackupAttestation).GetBackupAttestation()
	refs := requireOwnAttestation(t, attested, self, start, keySet, copies)

	// The inventory of the account lists the copies the node attested, each
	// seat and hash once; another account of the vault is an empty list.
	relay.Send(t, relaytest.BackupInventoryRequestFrame(vaultID, certified.ID))

	listed := awaitSignerFrame(t, relay, (*relayv1.SignerFrame).HasBackupInventory).GetBackupInventory()
	require.Equal(t, vaultID.UUID().String(), uuidOf(t, listed.GetVaultId()))
	require.Equal(t, certified.ID.UUID().String(), uuidOf(t, listed.GetAccountId()))

	held := make([]artifacts.BackupRef, 0, len(listed.GetBackups()))
	for _, entry := range listed.GetBackups() {
		held = append(held, artifacts.BackupRef{Seat: entry.GetSeat(), BackupHash: string(entry.GetBackupHash())})
	}

	require.ElementsMatch(t, refs, held, "the inventory names other copies than the node attested")

	stranger := ids.AccountID(uuid.Must(uuid.NewV7()))
	relay.Send(t, relaytest.BackupInventoryRequestFrame(vaultID, stranger))

	empty := awaitSignerFrame(t, relay, (*relayv1.SignerFrame).HasBackupInventory).GetBackupInventory()
	require.Equal(t, stranger.UUID().String(), uuidOf(t, empty.GetAccountId()))
	require.Empty(t, empty.GetBackups(), "an account the node holds no copy of was listed with copies")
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

		attestations = append(attestations, backuptest.Attestation(t, party, backuptest.AttestationMaking{
			VaultID: vaultID, AccountID: start.AccountID, VaultHash: start.VaultHash, KeySetHash: keySet.Hash(),
			RoundID: start.RoundID, Refs: refs, Change: nil, CreatedAt: time.Now(),
		}))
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
// process's role, with self's backend and custodian, under announcement.
func composedBackupPlane(
	t *testing.T, database *pgtest.Database, self backuptest.Party, announcement pairing.Announcement,
) *workersannouncementresponder.BackupPlane {
	t.Helper()

	return composedNodeOf(t, database, self, announcement).plane
}

// composedNode is what a session of one node reaches in the worker, as the
// signer process composes it: the backup plane, and the control reactions
// as far as a transfer's account manifest takes them.
type composedNode struct {
	plane   *workersannouncementresponder.BackupPlane
	control announcementresponder.ControlReactions
}

// composedNodeOf composes the node's backup rounds, recovery keys and
// transfers over database under the signer process's role, with self's
// backend and custodian, and hands one transfer service to the backup plane
// and to the worker, as the signer process does. The worker is the
// product's, composed with what a transfer's account manifest and its final
// certificate reach: the transfers, the switch, an empty registry of live
// attempts and whether announcement names share restore. A control of another
// class is not this composition's to answer.
func composedNodeOf(
	t *testing.T, database *pgtest.Database, self backuptest.Party, announcement pairing.Announcement,
) composedNode {
	t.Helper()

	parts := composedBackups(t, database, self)
	transfers := composedTransfers(t, parts.handle, self, parts.auditChain, parts.now)
	plane := workersannouncementresponder.NewBackupPlane(entrypoint.ProvideBackupPlaneParams(parts.rounds, parts.keys,
		entrypoint.ProvideTransfers(transfers), entrypoint.ProvideRestores(transfers), announcement, parts.now))

	worker := workersannouncementresponder.New(workersannouncementresponder.Dependencies{
		Transfers:        entrypoint.ProvideTransfers(transfers),
		Switches:         entrypoint.ProvideSwitches(parts.switches),
		Relay:            workersannouncementresponder.NewRelay(nil, nil, parts.now),
		Chains:           entrypoint.ProvideChainSet(),
		Now:              parts.now,
		RestoreAnnounced: entrypoint.ProvideRestoreAnnounced(announcement),
	})

	return composedNode{plane: plane, control: announcementresponder.ProvideControlReactions(worker)}
}

// backupParts are the pieces of a composed backup plane, and the switch of
// accounts its rounds take a later certificate through, which the worker
// shares.
type backupParts struct {
	handle     postgres.Handle
	switches   *transferservice.Switches
	rounds     *backupservice.Rounds
	keys       *backupservice.Keys
	auditChain *auditservice.Chain
	now        func() time.Time
}

// composedBackups composes the backup rounds, with the switch of accounts
// they take a later certificate through, and the recovery keys over database
// under the signer process's role, with self's backend and custodian.
func composedBackups(t *testing.T, database *pgtest.Database, self backuptest.Party) backupParts {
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

	switches := composedSwitches(t, handle, self, auditChain, now)

	rounds, err := backupservice.NewRounds(entrypoint.ProvideRoundsParams(
		manager, vaults, versions, recoveryKeys, postgres.NewBackupRepo(handle), accounts, library, custody,
		self.Custodian, auditChain, switches, entrypoint.ProvideChainSet(), now))
	require.NoError(t, err)

	return backupParts{handle: handle, switches: switches, rounds: rounds, keys: keys, auditChain: auditChain, now: now}
}

// composedTransfers is the transfers as the signer process composes them,
// over handle, with self's backend and custodian.
func composedTransfers(
	t *testing.T, handle postgres.Handle, self backuptest.Party, auditChain *auditservice.Chain, now func() time.Time,
) *transferservice.Transfers {
	t.Helper()

	manager := postgres.NewManager(handle)
	vaults := postgres.NewVaultRepo(handle)
	versions := postgres.NewVaultVersionRepo(handle)
	accounts := postgres.NewAccountRepo(handle)
	historyRepo := postgres.NewHistoryRepo(handle)

	histories, err := transferservice.NewHistories(entrypoint.ProvideHistoriesParams(
		manager, vaults, versions, historyRepo, self.Custodian, entrypoint.ProvideChainSet(), now))
	require.NoError(t, err)

	tries := postgres.NewTransferRepo(handle)

	transfers, err := transferservice.NewTransfers(entrypoint.ProvideTransfersParams(
		manager,
		vaults,
		versions,
		accounts,
		postgres.NewMaterialRepo(handle),
		postgres.NewCertificateRepo(handle),
		postgres.NewAcceptanceRepo(handle),
		historyRepo,
		histories,
		tries,
		postgres.NewOwnShareRepo(handle),
		postgres.NewBackupRepo(handle),
		postgres.NewRecoveryKeyRepo(handle),
		entrypoint.ProvideTransferLibrary(self.Backend),
		entrypoint.ProvideTransferCustody(self.Custodian),
		postgres.NewSettingsRepo(handle),
		auditChain,
		postgres.NewAuditEventRepo(handle),
		self.Custodian,
		entrypoint.ProvideChainSet(),
		now,
	))
	require.NoError(t, err)

	return transfers
}

// composedSwitches is the switch of accounts to a final certificate as the
// signer process composes it, over handle, with self's backend and
// custodian.
func composedSwitches(
	t *testing.T, handle postgres.Handle, self backuptest.Party, auditChain *auditservice.Chain, now func() time.Time,
) *transferservice.Switches {
	t.Helper()

	manager := postgres.NewManager(handle)
	vaults := postgres.NewVaultRepo(handle)
	versions := postgres.NewVaultVersionRepo(handle)
	historyRepo := postgres.NewHistoryRepo(handle)

	histories, err := transferservice.NewHistories(entrypoint.ProvideHistoriesParams(
		manager, vaults, versions, historyRepo, self.Custodian, entrypoint.ProvideChainSet(), now))
	require.NoError(t, err)

	switches, err := transferservice.NewSwitches(entrypoint.ProvideSwitchesParams(
		manager,
		vaults,
		versions,
		postgres.NewAccountRepo(handle),
		postgres.NewEpochRepo(handle),
		postgres.NewMaterialRepo(handle),
		postgres.NewCertificateRepo(handle),
		postgres.NewAcceptanceRepo(handle),
		historyRepo,
		histories,
		postgres.NewTransferRepo(handle),
		postgres.NewOwnShareRepo(handle),
		postgres.NewTransactionRepo(handle),
		postgres.NewSettingsRepo(handle),
		entrypoint.ProvideTransferLibrary(self.Backend),
		entrypoint.ProvideTransferCustody(self.Custodian),
		auditChain,
		self.Custodian,
		entrypoint.ProvideChainSet(),
		now,
	))
	require.NoError(t, err)

	return switches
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

// wireWait bounds a wait for a frame on the real wire as a whole: heartbeats
// keep every single read inside its patience, so a frame that never comes
// would otherwise be waited for until the test binary's own timeout.
const wireWait = 4 * patience

// awaitSignerFrame reads what the signer sent, heartbeats and all, until a
// frame that has the payload arrives, within wireWait.
func awaitSignerFrame(
	t *testing.T, relay *relaytest.Relay, has func(*relayv1.SignerFrame) bool,
) *relayv1.SignerFrame {
	t.Helper()

	deadline := time.Now().Add(wireWait)

	for time.Now().Before(deadline) {
		frame := relay.Receive(t)
		if has(frame) {
			return frame
		}
	}

	t.Fatal("the signer never sent the frame awaited")

	return nil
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
// the round start names, under keySet, signed with its identity: the seat is
// the node's seat in version, the own public share is the public part of the
// node's share of certified as another holder's library derives it from the
// fixture's share, and another holder's library verifies the ciphertext
// against that share and the account's key.
func requireOwnCopy(
	t *testing.T, signed pairing.SignedArtifact, parties []backuptest.Party, self backuptest.Party,
	version artifacts.VaultManifest, certified backuptest.Account, start pairing.BackupFrame,
	keySet artifacts.RecoveryKeySet,
) {
	t.Helper()

	copied, err := artifacts.DecodeShareBackup(signed.Canonical)
	require.NoError(t, err)

	copied.IdentitySignature = signed.IdentitySignature
	require.NoError(t, copied.Verify(self.Identity.IdentityPublicKey))
	require.Equal(t, self.ID.UUID(), copied.SignerID)
	require.Equal(t, version.VaultID, copied.VaultID)
	require.Equal(t, start.AccountID.UUID(), copied.AccountID)
	require.Equal(t, start.RoundID.UUID(), copied.RoundID)
	require.Equal(t, start.VaultHash, copied.VaultHash)
	require.Equal(t, keySet.Hash(), copied.KeySetHash)

	seat, seated := version.SeatOf(self.ID.UUID())
	require.True(t, seated)
	require.Equal(t, seat, copied.Seat, "the copy names a seat other than the node's")

	index := slices.IndexFunc(parties, func(p backuptest.Party) bool { return p.ID != self.ID })
	other := parties[index]

	ownPublicShare, err := other.Backend.OwnPublicShare(t.Context(), certified.Shares[self.ID])
	require.NoError(t, err)
	require.Equal(t, ownPublicShare, copied.OwnPublicShare,
		"the copy's own public share is not the public part of the node's share")

	label, err := artifacts.BackupLabel(version.VaultID, certified.ID.UUID(), seat, start.VaultHash, keySet.Hash())
	require.NoError(t, err)

	require.NoError(t, other.Backend.VerifyShare(t.Context(), mpc.VerifyShareRequest{
		Leaves: mpc.BackupLeaves{Version: version, KeySet: keySet}, Label: label,
		OwnPublicShare: ownPublicShare, PublicShare: copied.PublicShare,
		AccountPublicKey: certified.Certificate.PublicKey, Ciphertext: copied.Ciphertext,
	}), "another holder's library refused the node's copy")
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
