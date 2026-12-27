package announcementresponder_test

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/keyprofile"
	coresecp256k1 "github.com/vilna-io/vks-core/secp256k1"
	relayv1 "github.com/vilna-io/vks-proto/vks/relay/v1"
	"google.golang.org/protobuf/proto"

	"github.com/vilna-io/vks-signer/internal/app/accountservice"
	"github.com/vilna-io/vks-signer/internal/app/auditservice"
	"github.com/vilna-io/vks-signer/internal/app/transferservice"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	entrypoint "github.com/vilna-io/vks-signer/internal/entrypoints/signer"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/backuptest"
	"github.com/vilna-io/vks-signer/internal/testutil/relaytest"
	"github.com/vilna-io/vks-signer/internal/testutil/transfertest"
	"github.com/vilna-io/vks-signer/internal/transport/announcementresponder"
	workersannouncementresponder "github.com/vilna-io/vks-signer/internal/workers/announcementresponder"
)

// The restore of a seat, end to end: the build's own announcement in the
// hello, the product's control reactions and backup plane over a real
// database under the signer process's role, the node's own library backend
// and custodian, and the real gRPC adapter against the contract's own relay
// server. The node is N, the newcomer a later version gives L's seat to; A
// and B keep their seats and are nodes of their own, each with a database
// and a session over its own relay, composed the same way. Every key,
// share, copy and part is made at run time by the parties' own services.
//
// The hub's side is driven frame by frame: the account manifest of the
// transfer is answered with nothing and leaves N's try; A's and B's
// requests are answered on their sessions with their parts, sealed to the
// recipient key each looked up over its own session; and the bundle of the
// copy A holds, the base certificate, the two wire parts and the round's
// recovery keys is answered with N's restore attestation of the share the
// base records for the seat.
//
// The restore changes nothing the account signs with: N holds the share
// sealed beside its try and has no key material of the account, and A and B
// still sign with the shares they held before.
//
//nolint:paralleltest // shares the process environment with the other database tests here.
func TestASeatIsRestoredThroughASession(t *testing.T) {
	world := transfertest.NewWorld(t, backuptest.AnyTwo, transfertest.LayoutTwo)
	a, b, lost := world.Parties[0], world.Parties[1], world.Parties[2]
	seat := world.SeatOf(t, lost)
	newcomer := world.Replace(t, lost)
	accountID := world.Account.ID

	// N holds no state of the account; it keeps the base certificate as
	// history, as the control plane's certificate leaves it.
	recorded, err := world.Histories(t, newcomer).Record(t.Context(), accountID,
		*transfertest.CertificateFrame(world.Account.Certificate))
	require.NoError(t, err)
	require.Equal(t, transfer.RecordedStored, recorded)

	relay, session := connectedAsTransferNode(t, newcomer)

	manifest := world.Manifest(1)
	attemptID := ids.AttemptID(uuid.Must(uuid.NewV7()))
	deadline := time.Now().Add(10 * time.Minute).UnixMilli()

	relay.Send(t, transferManifestFrame(manifest, attemptID, world.Account.Certificate.KeyEpoch, deadline))
	try := awaitStoredTry(t, newcomer, accountID, manifest)
	require.Equal(t, attemptID, try.AttemptID)
	require.Equal(t, transfer.RoleNew, try.Role)

	// The issuers' parts, each from its own copy store, version and
	// recovery key, sealed to N: each request travels its issuer's session,
	// the issuer looks N up in the hub's directory over the same session,
	// and its part comes back on the wire.
	backupHash := heldCopyHash(t, a, accountID, seat)
	request := pairing.RestoreRequest{
		AccountID: accountID, AttemptID: attemptID, Manifest: manifest.Canonical(), Seat: seat,
		BackupHash: backupHash, DeadlineUnixMs: deadline, IncludeBackup: false, Certificate: nil,
	}

	parts := make([]pairing.SignedArtifact, 0, 2)
	for _, issuer := range []*transfertest.Party{a, b} {
		parts = append(parts, partOverASession(t, issuer, newcomer, request))
	}

	copied := heldCopy(t, a, backupHash)
	relay.Send(t, relaytest.ShareRestoreBundleFrame(pairing.RestoreBundle{
		AccountID: accountID, AttemptID: attemptID, Manifest: manifest.Canonical(),
		Certificate: *transfertest.CertificateFrame(world.Account.Certificate), Backup: copied, Parts: parts,
		RecoveryKeys:   newestRecoveryKeys(t, world, a, b, lost),
		DeadlineUnixMs: deadline,
	}))

	wire := awaitOnlySignerFrame(t, relay, (*relayv1.SignerFrame).HasShareRestoreAttestation).
		GetShareRestoreAttestation()

	attestation, err := artifacts.DecodeShareRestoreAttestation(wire.GetCanonical())
	require.NoError(t, err)

	attestation.IdentitySignature = bytes.Clone(wire.GetIdentitySignature())
	require.NoError(t, attestation.Verify(newcomer.Identity.IdentityPublicKey), "the attestation is not N's")
	require.Empty(t, attestation.Refusal, "N refused the restore")
	require.Equal(t, attemptID.UUID(), attestation.AttemptID)
	require.Equal(t, seat, attestation.Seat)
	require.Equal(t, backupHash, attestation.BackupHash)
	require.Equal(t, recordedShare(t, world.Account.Certificate, seat), attestation.OwnPublicShare,
		"the restored share is not the one the base certificate records for the seat")
	requireSameSession(t, relay, session)

	// The share is held sealed beside the try, and nowhere the account
	// signs from.
	restored, found, err := postgres.NewTransferRepo(newcomer.Owner).Restored(t.Context(), accountID)
	require.NoError(t, err)
	require.True(t, found, "N holds no restored share")
	require.Equal(t, null.From(attemptID), restored.AttemptID)
	require.Equal(t, seat, restored.Seat)
	require.Zero(t, rowCount(t, newcomer, "SELECT count(*) FROM key_material WHERE account_id = $1", accountID.UUID()),
		"the restored share reached N's key material")

	// The account still signs with its old state: A and B sign with the
	// shares they hold, as they held them before the restore.
	digest := sha256.Sum256([]byte("a transaction signed after a seat was restored"))
	shares := map[ids.SignerID]mpc.Material{
		a.ID: storedShare(t, world, a), b.ID: storedShare(t, world, b),
	}
	protocol := world.Account.Manifest.Protocol

	signature := backuptest.SignTogether(t, []backuptest.Party{a.Party, b.Party}, world.Current, protocol.Suite,
		shares, digest)
	require.NoError(t, coresecp256k1.Verify(world.Account.Certificate.PublicKey, digest, signature),
		"the kept holders' signature does not verify under the account key")

	require.NoError(t, session.stop(t))
}

// A holder the transfer keeps in its seat answers the manifest of the
// transfer, arriving through its session, with the key attestation it
// stored with the try, and a repeat of the manifest with the same bytes.
//
//nolint:paralleltest // shares the process environment with the other database tests here.
func TestAKeptHolderAnswersATransferManifestWithItsKeyAttestation(t *testing.T) {
	world := transfertest.NewWorld(t, backuptest.AnyTwo, transfertest.LayoutTwo)
	kept, lost := world.Parties[0], world.Parties[2]
	world.Replace(t, lost)

	relay, session := connectedAsTransferNode(t, kept)

	manifest := world.Manifest(1)
	attemptID := ids.AttemptID(uuid.Must(uuid.NewV7()))
	deadline := time.Now().Add(10 * time.Minute).UnixMilli()

	relay.Send(t, transferManifestFrame(manifest, attemptID, world.Account.Certificate.KeyEpoch, deadline))
	first := awaitOnlySignerFrame(t, relay, (*relayv1.SignerFrame).HasKeyAttestation).GetKeyAttestation()

	try := awaitStoredTry(t, kept, world.Account.ID, manifest)
	require.Equal(t, attemptID, try.AttemptID)
	require.Equal(t, transfer.RoleKept, try.Role)
	require.NotNil(t, try.KeyAttestation)
	require.Equal(t, try.KeyAttestation.Canonical, first.GetCanonical(), "the answer is not the stored attestation")
	require.Equal(t, try.KeyAttestation.IdentitySignature, first.GetIdentitySignature())

	relay.Send(t, transferManifestFrame(manifest, attemptID, world.Account.Certificate.KeyEpoch, deadline+1000))
	again := awaitOnlySignerFrame(t, relay, (*relayv1.SignerFrame).HasKeyAttestation).GetKeyAttestation()
	require.Equal(t, first.GetCanonical(), again.GetCanonical(), "a repeat was not answered byte for byte")
	require.Equal(t, first.GetIdentitySignature(), again.GetIdentitySignature())

	requireSameSession(t, relay, session)
	require.NoError(t, session.stop(t))
}

// A seat's new holder that has not restored its share yet has nothing to
// send when the manifest of the transfer arrives through its session: it
// admits the try and answers no frame.
//
//nolint:paralleltest // shares the process environment with the other database tests here.
func TestANewHolderSaysNothingToATransferManifestBeforeItsRestore(t *testing.T) {
	world := transfertest.NewWorld(t, backuptest.AnyTwo, transfertest.LayoutTwo)
	newcomer := world.Replace(t, world.Parties[2])

	recorded, err := world.Histories(t, newcomer).Record(t.Context(), world.Account.ID,
		*transfertest.CertificateFrame(world.Account.Certificate))
	require.NoError(t, err)
	require.Equal(t, transfer.RecordedStored, recorded)

	relay, session := connectedAsTransferNode(t, newcomer)

	manifest := world.Manifest(1)
	attemptID := ids.AttemptID(uuid.Must(uuid.NewV7()))
	deadline := time.Now().Add(10 * time.Minute).UnixMilli()

	relay.Send(t, transferManifestFrame(manifest, attemptID, world.Account.Certificate.KeyEpoch, deadline))
	try := awaitStoredTry(t, newcomer, world.Account.ID, manifest)
	require.Equal(t, transfer.RoleNew, try.Role)

	// An answer would follow the try's commit at once; the wait covers it
	// many times over.
	requireOnlyQuiet(t, relay, quietWait)
	requireSameSession(t, relay, session)
	require.NoError(t, session.stop(t))
}

// quietWait is how long a test watches the wire for a frame that must not
// come.
const quietWait = 25 * tick

// connectedAsTransferNode is a session of party over the real adapter, its
// hello announcing what this build announces, with the product's control
// reactions and backup plane over the party's database, and its handshake
// against the contract's own server done.
func connectedAsTransferNode(t *testing.T, party *transfertest.Party) (*relaytest.Relay, *harness) {
	t.Helper()

	announcement, err := entrypoint.ProvideAnnouncement("v1.2.3", entrypoint.ProvideChainSet())
	require.NoError(t, err)
	require.True(t, announcement.AnnouncesShareRestore(), "the build does not announce share restore")

	node := composedNodeOf(t, party.Database, party.Party, announcement)

	return connectedWith(t, party.Party, node.plane, node.control, announcement)
}

// transferManifestFrame renders the Hub's announcement of manifest, a
// transfer from the base at baseKeyEpoch, under attemptID until deadline.
func transferManifestFrame(
	manifest artifacts.AccountManifest, attemptID ids.AttemptID, baseKeyEpoch uint64, deadline int64,
) *relayv1.HubFrame {
	accountID, attempt := manifest.AccountID, attemptID.UUID()

	wire := &relayv1.HubFrame{}
	wire.SetAccountManifest(relayv1.AccountManifest_builder{
		AccountId: accountID[:], AttemptId: attempt[:],
		StartsAtUnixMs: new(time.Now().UnixMilli()), ManifestCanonical: manifest.Canonical(),
		KeyEpoch: new(manifest.KeyEpoch), AttemptDeadlineUnixMs: new(deadline), BaseKeyEpoch: new(baseKeyEpoch),
	}.Build())

	return wire
}

// partOverASession is issuer's part of the restore request names, taken
// from the wire of a session of its own: the hub's directory answers
// recipient's keys, the request is sent, and the part the issuer answers is
// checked to be its signed part for recipient, issued after it asked the
// directory for recipient.
func partOverASession(
	t *testing.T, issuer, recipient *transfertest.Party, request pairing.RestoreRequest,
) pairing.SignedArtifact {
	t.Helper()

	relay, session := connectedAsTransferNode(t, issuer)

	recipientID := recipient.ID.UUID()
	relay.Answer([]*relayv1.SignerBundle{relayv1.SignerBundle_builder{
		SignerId:            recipientID[:],
		IdentityPublicKey:   bytes.Clone(recipient.Identity.IdentityPublicKey),
		EncryptionPublicKey: bytes.Clone(recipient.Identity.EncryptionPublicKey),
	}.Build()})

	relay.Send(t, relaytest.ShareRestoreRequestFrame(request))

	wire := awaitOnlySignerFrame(t, relay, (*relayv1.SignerFrame).HasShareRestorePart).GetShareRestorePart()
	signed := pairing.SignedArtifact{Canonical: wire.GetCanonical(), IdentitySignature: wire.GetIdentitySignature()}

	part, err := artifacts.DecodeShareRestorePart(signed.Canonical)
	require.NoError(t, err)

	part.IdentitySignature = bytes.Clone(signed.IdentitySignature)
	require.NoError(t, part.Verify(issuer.Identity.IdentityPublicKey), "the part is not signed by party %s", issuer.ID)
	require.Empty(t, part.Refusal, "party %s refused the request", issuer.ID)
	require.Equal(t, issuer.ID.UUID(), part.IssuerSignerID)
	require.Equal(t, recipientID, part.RecipientSignerID)
	require.Equal(t, request.AttemptID.UUID(), part.AttemptID)
	require.Equal(t, request.Seat, part.Seat)
	require.Equal(t, request.BackupHash, part.BackupHash)
	require.NotEmpty(t, part.Part, "party %s answered a part without its sealed share", issuer.ID)

	asked := relay.Resolved()
	require.Len(t, asked, 1, "party %s did not ask the directory once", issuer.ID)
	require.Equal(t, [][]byte{recipientID[:]}, asked[0], "party %s asked the directory for another signer", issuer.ID)

	requireSameSession(t, relay, session)
	require.NoError(t, session.stop(t))

	return signed
}

// awaitStoredTry waits until party holds a try of the account under
// manifest, and returns it.
func awaitStoredTry(
	t *testing.T, party *transfertest.Party, accountID ids.AccountID, manifest artifacts.AccountManifest,
) *transfer.Try {
	t.Helper()

	tries := postgres.NewTransferRepo(party.Owner)

	var stored *transfer.Try

	require.Eventually(t, func() bool {
		try, found, err := tries.AccountTry(t.Context(), accountID)
		if err != nil || !found || try.ManifestHash != manifest.Hash() {
			return false
		}

		stored = try

		return true
	}, wireWait, tick/2, "party %s never admitted the try", party.ID)

	return stored
}

// awaitOnlySignerFrame is awaitSignerFrame on a wire that must carry nothing
// else on the way but what a quiet session sends.
func awaitOnlySignerFrame(
	t *testing.T, relay *relaytest.Relay, has func(*relayv1.SignerFrame) bool,
) *relayv1.SignerFrame {
	t.Helper()

	deadline := time.Now().Add(wireWait)

	for time.Now().Before(deadline) {
		frame := relay.Receive(t)
		if has(frame) {
			return frame
		}

		requireQuietFrame(t, frame)
	}

	t.Fatal("the signer never sent the frame awaited")

	return nil
}

// requireOnlyQuiet reads the wire for wait and fails on any frame other
// than what a quiet session sends. Each read waits within the relay's
// patience, which the session's heartbeats (every tick) keep it inside.
func requireOnlyQuiet(t *testing.T, relay *relaytest.Relay, wait time.Duration) {
	t.Helper()

	for deadline := time.Now().Add(wait); time.Now().Before(deadline); {
		requireQuietFrame(t, relay.Receive(t))
	}
}

// requireQuietFrame fails unless frame is one a session sends of its own
// accord: a heartbeat, or the recovery key announcement of the key pass at
// attach.
func requireQuietFrame(t *testing.T, frame *relayv1.SignerFrame) {
	t.Helper()

	payload := frame.WhichPayload()
	if payload != relayv1.SignerFrame_Heartbeat_case && payload != relayv1.SignerFrame_RecoveryKeyAnnouncement_case {
		t.Fatalf("the signer sent a frame it owed no one: %v", payload)
	}
}

// heldCopyHash is the hash of the newest copy of seat of the account party
// holds.
func heldCopyHash(t *testing.T, party *transfertest.Party, accountID ids.AccountID, seat string) string {
	t.Helper()

	var hash string
	require.NoError(t, party.Database.Owner.QueryRow(t.Context(), `
		SELECT backup_hash FROM backup_copies WHERE account_id = $1 AND seat = $2
		ORDER BY round_id DESC LIMIT 1`, accountID.UUID(), seat).Scan(&hash))

	return hash
}

// heldCopy is party's stored copy with backupHash as a frame carries it.
func heldCopy(t *testing.T, party *transfertest.Party, backupHash string) pairing.SignedArtifact {
	t.Helper()

	var copied pairing.SignedArtifact
	require.NoError(t, party.Database.Owner.QueryRow(t.Context(),
		"SELECT canonical, identity_signature FROM backup_copies WHERE backup_hash = $1", backupHash).
		Scan(&copied.Canonical, &copied.IdentitySignature))

	return copied
}

// newestRecoveryKeys are the parties' newest recovery key announcements of
// the vault, each as its node stored it.
func newestRecoveryKeys(
	t *testing.T, world *transfertest.World, parties ...*transfertest.Party,
) []pairing.SignedArtifact {
	t.Helper()

	keys := make([]pairing.SignedArtifact, 0, len(parties))

	for _, party := range parties {
		key, found, err := postgres.NewRecoveryKeyRepo(party.Owner).Newest(t.Context(), world.VaultID())
		require.NoError(t, err)
		require.True(t, found, "party %s holds no recovery key of the vault", party.ID)

		keys = append(keys, pairing.SignedArtifact{
			Canonical: key.Announcement.Canonical, IdentitySignature: key.Announcement.IdentitySignature,
		})
	}

	return keys
}

// recordedShare is the own public share certificate records for seat.
func recordedShare(t *testing.T, certificate *artifacts.AccountCertificate, seat string) []byte {
	t.Helper()

	for _, attestation := range certificate.KeyAttestations {
		if attestation.Seat == seat {
			return attestation.OwnPublicShare
		}
	}

	require.Fail(t, "the certificate records no share for the seat")

	return nil
}

// storedShare is party's share of the world's account as its node stores
// it, opened by its own custodian and zeroed when the test ends. It must be
// the share the party held from the start: a restore elsewhere leaves it as
// it was.
func storedShare(t *testing.T, world *transfertest.World, party *transfertest.Party) mpc.Material {
	t.Helper()

	stored, found, err := postgres.NewMaterialRepo(party.Owner).
		GetByAccountIDAndKeyEpoch(t.Context(), world.Account.ID, 0)
	require.NoError(t, err)
	require.True(t, found, "party %s holds no key material of the account", party.ID)

	sealed, err := secret.DecodeSealed(stored.SealedBytes)
	require.NoError(t, err)

	opened, err := party.Custodian.Material().Open(t.Context(), domainsigner.MaterialBinding{
		AccountID: stored.AccountID, KeyEpoch: uint64(stored.KeyEpoch),
		Suite: stored.Suite, BackendVersion: stored.BackendVersion,
	}, sealed)
	require.NoError(t, err)
	t.Cleanup(opened.Zero)

	require.True(t, bytes.Equal(world.Account.Shares[party.ID].Bytes(), opened.Bytes()),
		"party %s's key material changed", party.ID)

	return opened
}

// rowCount runs a count query against party's database as its owner.
func rowCount(t *testing.T, party *transfertest.Party, query string, args ...any) int {
	t.Helper()

	var count int
	require.NoError(t, party.Database.Owner.QueryRow(t.Context(), query, args...).Scan(&count))

	return count
}

// fullNode is what every session of one node reaches in the worker, as the
// signer process composes it: the backup plane, the control reactions, the
// relay plane and the drain, over one worker and one registry of live
// attempts.
type fullNode struct {
	plane   *workersannouncementresponder.BackupPlane
	control announcementresponder.ControlReactions
	mpc     announcementresponder.MPCReactions
	drain   announcementresponder.SessionDrain
}

// composedFullNodeOf composes party's node as the signer process does, over
// its database under the signer process's role, with its own backend and
// custodian: the transfers, the switch and the backup plane of
// composedNodeOf, and beside them the ceremonies, the self-tests of transfer
// tries, the native execution with the library backend, and the relay
// registry with real envelopes. Key generation, signing announcements and
// vault frames are not this composition's to answer.
func composedFullNodeOf(t *testing.T, party *transfertest.Party, announcement pairing.Announcement) fullNode {
	t.Helper()

	parts := composedBackups(t, party.Database, party.Party)
	handle := parts.handle
	custodian := party.Custodian
	transfers := composedTransfers(t, handle, party.Party, parts.auditChain, parts.now)
	plane := workersannouncementresponder.NewBackupPlane(entrypoint.ProvideBackupPlaneParams(parts.rounds, parts.keys,
		entrypoint.ProvideTransfers(transfers), entrypoint.ProvideRestores(transfers), announcement, parts.now))

	manager := postgres.NewManager(handle)
	accounts := postgres.NewAccountRepo(handle)
	versions := postgres.NewVaultVersionRepo(handle)
	materials := postgres.NewMaterialRepo(handle)
	certificates := postgres.NewCertificateRepo(handle)
	attemptRows := postgres.NewCeremonyAttemptRepo(handle)
	selfTestRows := postgres.NewSelfTestRepo(handle)
	tries := postgres.NewTransferRepo(handle)

	ceremonies := accountservice.NewCeremonies(accountservice.CeremoniesParams{
		Manager:      accountservice.ProvideManager(manager),
		Accounts:     accountservice.ProvideAccounts(accounts),
		Epochs:       accountservice.ProvideEpochs(postgres.NewEpochRepo(handle)),
		Attempts:     accountservice.ProvideAttempts(attemptRows),
		Materials:    accountservice.ProvideMaterials(materials),
		Certificates: accountservice.ProvideCertificates(certificates),
		Auditor:      accountservice.ProvideAuditAppender(parts.auditChain),
		Identity:     accountservice.ProvideCertificateIdentity(custodian),
		SelfTests:    accountservice.ProvideSelfTestLoss(selfTestRows),
		LeftBehind:   accountservice.ProvideSigningLeftBehind(postgres.NewTransactionRepo(handle)),
		Now:          parts.now,
	})

	relay := workersannouncementresponder.NewRelay(workersannouncementresponder.ProvideEnvelopes(custodian),
		entrypoint.ProvideAdoptedAttempts(ceremonies, selfTestRows), parts.now)
	execution := entrypoint.ProvideAttemptExecution(
		entrypoint.ProvideMPCBackend(party.Backend), entrypoint.ProvideNativeAttempts(relay),
		entrypoint.ProvideAttemptBindings(accounts, versions, materials),
		entrypoint.ProvideTryBindings(selfTestRows, tries),
		entrypoint.ProvideMaterialCustody(custodian), entrypoint.ProvideAttestor(custodian),
		entrypoint.ProvideChainSet(), parts.now)

	selfTests, err := transferservice.NewSelfTests(entrypoint.ProvideSelfTestsParams(
		manager, postgres.NewVaultRepo(handle), versions, accounts, materials, certificates,
		postgres.NewHistoryRepo(handle), tries, selfTestRows, attemptRows, entrypoint.ProvideSelfTestLive(relay),
		custodian, parts.now))
	require.NoError(t, err)

	records := auditservice.NewRecords(auditservice.ProvideRecordManager(manager), parts.auditChain)

	worker := workersannouncementresponder.New(workersannouncementresponder.Dependencies{
		Accounts:         workersannouncementresponder.ProvideAccounts(ceremonies),
		Ceremonies:       entrypoint.ProvideCeremonies(ceremonies),
		Evidence:         workersannouncementresponder.ProvideEvidence(records),
		Execution:        execution,
		Transfers:        entrypoint.ProvideTransfers(transfers),
		Switches:         composedSwitches(t, handle, party.Party, parts.auditChain, parts.now),
		TrySelfTests:     entrypoint.ProvideTrySelfTests(selfTests),
		Relay:            relay,
		Chains:           entrypoint.ProvideChainSet(),
		Now:              parts.now,
		RestoreAnnounced: entrypoint.ProvideRestoreAnnounced(announcement),
	})

	return fullNode{
		plane:   plane,
		control: announcementresponder.ProvideControlReactions(worker),
		mpc:     announcementresponder.ProvideMPCReactions(worker),
		drain:   announcementresponder.ProvideSessionDrain(worker),
	}
}

// connectedAsFullNode is a session of party over the real adapter, its
// hello announcing what this build announces, with every reaction of
// composedFullNodeOf, and its handshake against the contract's own server
// done.
func connectedAsFullNode(t *testing.T, party *transfertest.Party) (*relaytest.Relay, *harness) {
	t.Helper()

	announcement, err := entrypoint.ProvideAnnouncement("v1.2.3", entrypoint.ProvideChainSet())
	require.NoError(t, err)

	node := composedFullNodeOf(t, party, announcement)

	return connectedWithReactions(t, party.Party, sessionReactions(node), announcement)
}

// The transfer of a seat through every node's session, from the key
// attestations to the self-test of the try: N is the newcomer a later
// version gives L's seat to, A and B keep their seats, and each is a node
// of its own as the signer process composes it, with its database, its
// library backend and custodian, and a session over the real gRPC adapter
// against a relay server of its own. The test is the hub: it routes every
// MPC envelope a node sends to its recipient's session, acknowledges it to
// its sender, and answers each node's directory lookups with the members
// of the quorum it is sent.
//
// The hub's side, frame by frame: the manifest of the try to A and B is
// answered with each one's key attestation of the share it carries; A's and
// B's requests for N's part and N's bundle are answered with N's restore
// attestation; the manifest to N then with N's key attestation of the share
// it restored; and one activation request per minimal quorum of the target
// that contains N, one quorum at a time, with an activation attestation from
// each member and, from the member with the smallest id, a quorum signature
// that verifies under the base certificate's key.
//
// The account then signs a transaction with its old state, A and B, as
// before.
//
//nolint:paralleltest // shares the process environment with the other database tests here.
func TestAKeyAttestationAndASelfTestThroughASession(t *testing.T) {
	world := transfertest.NewWorld(t, backuptest.AnyTwo, transfertest.LayoutTwo)
	a, b, lost := world.Parties[0], world.Parties[1], world.Parties[2]
	seat := world.SeatOf(t, lost)
	newcomer := world.Replace(t, lost)
	accountID := world.Account.ID

	recorded, err := world.Histories(t, newcomer).Record(t.Context(), accountID,
		*transfertest.CertificateFrame(world.Account.Certificate))
	require.NoError(t, err)
	require.Equal(t, transfer.RecordedStored, recorded)

	hub := newWireHub(t, a, b, newcomer)

	manifest := world.Manifest(1)
	attemptID := ids.AttemptID(uuid.Must(uuid.NewV7()))
	deadline := time.Now().Add(10 * time.Minute).UnixMilli()
	baseEpoch := world.Account.Certificate.KeyEpoch

	before := map[ids.SignerID]*account.Account{
		a.ID: storedAccount(t, a, accountID), b.ID: storedAccount(t, b, accountID),
	}

	// The holders that keep their seats answer the manifest with the key
	// attestation of the share each carries into the target.
	for _, kept := range []*transfertest.Party{a, b} {
		relay := hub.relayOf(kept.ID)
		relay.Send(t, transferManifestFrame(manifest, attemptID, baseEpoch, deadline))

		attested := keyAttestationOnTheWire(t, world, kept,
			awaitOnlySignerFrame(t, relay, (*relayv1.SignerFrame).HasKeyAttestation))
		require.Equal(t, artifacts.KeyOriginCarried, attested.Origin)
		require.Equal(t, world.SeatOf(t, kept), attested.Seat)
		require.Equal(t, recordedShare(t, world.Account.Certificate, attested.Seat), attested.OwnPublicShare,
			"party %s carries another share than the base records for its seat", kept.ID)
	}

	// N admits the try and has nothing to say until it restored its share.
	newRelay := hub.relayOf(newcomer.ID)
	newRelay.Send(t, transferManifestFrame(manifest, attemptID, baseEpoch, deadline))
	require.Equal(t, transfer.RoleNew, awaitStoredTry(t, newcomer, accountID, manifest).Role)

	backupHash := heldCopyHash(t, a, accountID, seat)
	request := pairing.RestoreRequest{
		AccountID: accountID, AttemptID: attemptID, Manifest: manifest.Canonical(), Seat: seat,
		BackupHash: backupHash, DeadlineUnixMs: deadline, IncludeBackup: false, Certificate: nil,
	}

	parts := make([]pairing.SignedArtifact, 0, 2)
	for _, issuer := range []*transfertest.Party{a, b} {
		parts = append(parts, hub.partFor(t, issuer, newcomer, request))
	}

	newRelay.Send(t, relaytest.ShareRestoreBundleFrame(pairing.RestoreBundle{
		AccountID: accountID, AttemptID: attemptID, Manifest: manifest.Canonical(),
		Certificate: *transfertest.CertificateFrame(world.Account.Certificate),
		Backup:      heldCopy(t, a, backupHash), Parts: parts,
		RecoveryKeys:   newestRecoveryKeys(t, world, a, b, lost),
		DeadlineUnixMs: deadline,
	}))

	restoreWire := awaitOnlySignerFrame(t, newRelay, (*relayv1.SignerFrame).HasShareRestoreAttestation).
		GetShareRestoreAttestation()
	restoreAttestation, err := artifacts.DecodeShareRestoreAttestation(restoreWire.GetCanonical())
	require.NoError(t, err)
	require.Empty(t, restoreAttestation.Refusal, "N refused the restore")

	// The next manifest is answered with the key attestation of the share N
	// restored, which the base records for the seat.
	newRelay.Send(t, transferManifestFrame(manifest, attemptID, baseEpoch, deadline+1000))

	restored := keyAttestationOnTheWire(t, world, newcomer,
		awaitOnlySignerFrame(t, newRelay, (*relayv1.SignerFrame).HasKeyAttestation))
	require.Equal(t, artifacts.KeyOriginRestored, restored.Origin)
	require.Equal(t, seat, restored.Seat)
	require.Equal(t, recordedShare(t, world.Account.Certificate, seat), restored.OwnPublicShare)

	// Every minimal quorum of the target that contains N signs the try's
	// challenge, one quorum at a time.
	profile, known := keyprofile.For(world.Account.Manifest.Protocol.Suite)
	require.True(t, known)

	quorums := quorumsWith(t, world, newcomer)
	require.Len(t, quorums, 2, "N is not in two minimal quorums of the target")

	for _, quorum := range quorums {
		selfTest := ids.AttemptID(uuid.Must(uuid.NewV7()))
		challenge := tryChallenge(t, world, manifest, selfTest)

		answers := hub.selfTest(t, challenge, quorum, time.Now().Add(2*time.Minute))

		for _, member := range quorum {
			answer := answers[member]

			attestation, decodeErr := artifacts.DecodeActivationAttestation(answer.GetCanonical())
			require.NoError(t, decodeErr)

			attestation.IdentitySignature = bytes.Clone(answer.GetIdentitySignature())
			require.NoError(t, attestation.Verify(hub.partyOf(member).Identity.IdentityPublicKey),
				"the activation attestation is not member %s's", member)
			require.Equal(t, member.UUID(), attestation.SignerID)
			require.Equal(t, challenge.Hash(), attestation.ChallengeHash)
			require.Equal(t, manifest.Hash(), attestation.AccountManifestHash)
			require.Equal(t, manifest.KeyEpoch, attestation.KeyEpoch)
			require.Equal(t, sortedQuorum(quorum), attestation.QuorumSignerIDs,
				"member %s attests another quorum than the request's", member)

			if member != quorum[0] {
				require.Empty(t, answer.GetQuorumSignature(), "a member other than the first signed for the quorum")
			}
		}

		digest := challenge.Digest()
		require.NoError(t,
			profile.Verify(world.Account.Certificate.PublicKey, digest[:], answers[quorum[0]].GetQuorumSignature()),
			"the quorum's signature does not verify under the base certificate's key")
	}

	for _, party := range []*transfertest.Party{a, b, newcomer} {
		requireSameSession(t, hub.relayOf(party.ID), hub.sessions[party.ID])
	}

	// The account still signs with its old state: A and B sign with the
	// shares they hold, as they held them before the transfer.
	digest := sha256.Sum256([]byte("a transaction signed after a self-test of a transfer"))
	shares := map[ids.SignerID]mpc.Material{a.ID: storedShare(t, world, a), b.ID: storedShare(t, world, b)}

	signature := backuptest.SignTogether(t, []backuptest.Party{a.Party, b.Party}, world.Current,
		world.Account.Manifest.Protocol.Suite, shares, digest)
	require.NoError(t, coresecp256k1.Verify(world.Account.Certificate.PublicKey, digest, signature),
		"the kept holders' signature does not verify under the account key")

	// Nothing switched the account: each kept holder's row has the state,
	// key epoch and active certificate it had before the transfer began.
	for _, kept := range []*transfertest.Party{a, b} {
		was, is := before[kept.ID], storedAccount(t, kept, accountID)
		require.Equal(t, was.State, is.State, "party %s's account changed its state", kept.ID)
		require.Equal(t, was.KeyEpoch, is.KeyEpoch, "party %s's account changed its key epoch", kept.ID)
		require.Equal(t, was.ActiveCertificateHash, is.ActiveCertificateHash,
			"party %s's account changed its active certificate", kept.ID)
	}
}

// storedAccount is party's row of the account.
func storedAccount(t *testing.T, party *transfertest.Party, accountID ids.AccountID) *account.Account {
	t.Helper()

	stored, found, err := postgres.NewAccountRepo(party.Owner).GetByAccountID(t.Context(), accountID)
	require.NoError(t, err)
	require.True(t, found, "party %s holds no row of the account", party.ID)

	return stored
}

// sortedQuorum is quorum's ids sorted by their bytes, as an attestation
// names them.
func sortedQuorum(quorum []ids.SignerID) []uuid.UUID {
	sorted := make([]uuid.UUID, len(quorum))
	for i, member := range quorum {
		sorted[i] = member.UUID()
	}

	slices.SortFunc(sorted, func(x, y uuid.UUID) int { return bytes.Compare(x[:], y[:]) })

	return sorted
}

// wireHub is the hub of several full nodes, each with a session over a
// relay server of its own.
type wireHub struct {
	parties  map[ids.SignerID]*transfertest.Party
	relays   map[ids.SignerID]*relaytest.Relay
	sessions map[ids.SignerID]*harness
}

func newWireHub(t *testing.T, parties ...*transfertest.Party) *wireHub {
	t.Helper()

	hub := &wireHub{
		parties: map[ids.SignerID]*transfertest.Party{}, relays: map[ids.SignerID]*relaytest.Relay{},
		sessions: map[ids.SignerID]*harness{},
	}

	for _, party := range parties {
		relay, session := connectedAsFullNode(t, party)
		hub.parties[party.ID], hub.relays[party.ID], hub.sessions[party.ID] = party, relay, session
	}

	return hub
}

func (h *wireHub) relayOf(signerID ids.SignerID) *relaytest.Relay { return h.relays[signerID] }

func (h *wireHub) partyOf(signerID ids.SignerID) *transfertest.Party { return h.parties[signerID] }

// answerDirectory has signerID's relay answer every lookup with the bundles
// of peers.
func (h *wireHub) answerDirectory(signerID ids.SignerID, peers ...ids.SignerID) {
	bundles := make([]*relayv1.SignerBundle, 0, len(peers))

	for _, peer := range peers {
		party, id := h.parties[peer], peer.UUID()
		bundles = append(bundles, relayv1.SignerBundle_builder{
			SignerId:            id[:],
			IdentityPublicKey:   bytes.Clone(party.Identity.IdentityPublicKey),
			EncryptionPublicKey: bytes.Clone(party.Identity.EncryptionPublicKey),
		}.Build())
	}

	h.relays[signerID].Answer(bundles)
}

// partFor sends issuer, on its session, the request for recipient's part,
// and returns the part it answers, checked to be its own for recipient.
func (h *wireHub) partFor(
	t *testing.T, issuer, recipient *transfertest.Party, request pairing.RestoreRequest,
) pairing.SignedArtifact {
	t.Helper()

	relay := h.relays[issuer.ID]
	h.answerDirectory(issuer.ID, recipient.ID)
	relay.Send(t, relaytest.ShareRestoreRequestFrame(request))

	wire := awaitOnlySignerFrame(t, relay, (*relayv1.SignerFrame).HasShareRestorePart).GetShareRestorePart()

	part, err := artifacts.DecodeShareRestorePart(wire.GetCanonical())
	require.NoError(t, err)

	part.IdentitySignature = bytes.Clone(wire.GetIdentitySignature())
	require.NoError(t, part.Verify(issuer.Identity.IdentityPublicKey), "the part is not signed by party %s", issuer.ID)
	require.Empty(t, part.Refusal, "party %s refused the request", issuer.ID)
	require.Equal(t, recipient.ID.UUID(), part.RecipientSignerID)

	return pairing.SignedArtifact{Canonical: wire.GetCanonical(), IdentitySignature: wire.GetIdentitySignature()}
}

// selfTest sends every member of quorum the activation request of
// challenge, with each one's directory answering the other members, and
// routes the envelopes the members send one another until every member
// answered its attestation, within wireWait. Any error frame fails the
// test.
func (h *wireHub) selfTest(
	t *testing.T, challenge *artifacts.ActivationChallenge, quorum []ids.SignerID, deadline time.Time,
) map[ids.SignerID]*relayv1.ActivationAttestation {
	t.Helper()

	for _, member := range quorum {
		h.answerDirectory(member, slices.DeleteFunc(slices.Clone(quorum),
			func(id ids.SignerID) bool { return id == member })...)
	}

	frames, stop := h.merged(quorum)
	defer stop()

	attemptID := ids.AttemptID(challenge.AttemptID)
	for _, member := range quorum {
		h.relays[member].Send(t, activationRequestFrame(challenge.Canonical(), attemptID, quorum, deadline.UnixMilli()))
	}

	answers := make(map[ids.SignerID]*relayv1.ActivationAttestation, len(quorum))
	due := map[string]*relayv1.RelayEnvelope{}
	until := time.After(wireWait)

	// The hub holds every envelope until its recipient accepts it, and
	// delivers it again at its pace meanwhile: an envelope that reaches a
	// member before its run started is answered with silence.
	redeliver := time.NewTicker(tick)
	defer redeliver.Stop()

	for len(answers) < len(quorum) {
		var sent fromSigner

		select {
		case sent = <-frames:
		case <-redeliver.C:
			for _, envelope := range due {
				h.deliver(t, envelope)
			}

			continue
		case <-until:
			t.Fatalf("%d of %d members answered the self-test", len(answers), len(quorum))
		}

		switch {
		case sent.frame.HasMpcRelay():
			envelope := sent.frame.GetMpcRelay()
			h.store(t, sent.signer, envelope)
			due[string(envelope.GetMessageId())] = envelope
			h.deliver(t, envelope)
		case sent.frame.HasRelayAccepted():
			delete(due, string(sent.frame.GetRelayAccepted().GetMessageId()))
		case sent.frame.HasActivationAttestation():
			answers[sent.signer] = sent.frame.GetActivationAttestation()
		case sent.frame.HasProtocolError():
			refusal := sent.frame.GetProtocolError()
			t.Fatalf("member %s answered the self-test with %v: %s",
				sent.signer, refusal.GetCode(), refusal.GetMessage())
		default:
			// Heartbeats and the key pass's announcements: a quiet session's own.
		}
	}

	return answers
}

// store acknowledges sender's envelope as stored by the hub.
func (h *wireHub) store(t *testing.T, sender ids.SignerID, envelope *relayv1.RelayEnvelope) {
	t.Helper()

	stored := &relayv1.HubFrame{}
	stored.SetRelayStored(relayv1.RelayStored_builder{
		MessageId: envelope.GetMessageId(), AttemptId: envelope.GetAttemptId(),
	}.Build())
	h.relays[sender].Send(t, stored)
}

// deliver sends envelope to its recipient's session.
func (h *wireHub) deliver(t *testing.T, envelope *relayv1.RelayEnvelope) {
	t.Helper()

	recipient, err := uuid.FromBytes(envelope.GetRecipientSignerId())
	require.NoError(t, err)

	relay, known := h.relays[ids.SignerID(recipient)]
	require.True(t, known, "an envelope names a recipient outside the hub")

	delivered := &relayv1.HubFrame{}
	delivered.SetMpcRelay(proto.CloneOf(envelope))
	relay.Send(t, delivered)
}

// fromSigner is a frame one member sent.
type fromSigner struct {
	signer ids.SignerID
	frame  *relayv1.SignerFrame
}

// merged forwards what every member of quorum sends onto one lane, until
// stop is called.
func (h *wireHub) merged(quorum []ids.SignerID) (<-chan fromSigner, func()) {
	frames := make(chan fromSigner)
	done := make(chan struct{})

	var forwarding sync.WaitGroup

	for _, member := range quorum {
		inbound := h.relays[member].Inbound()

		forwarding.Go(func() {
			for {
				select {
				case frame := <-inbound:
					select {
					case frames <- fromSigner{signer: member, frame: frame}:
					case <-done:
						return
					}
				case <-done:
					return
				}
			}
		})
	}

	return frames, func() {
		close(done)
		forwarding.Wait()
	}
}

// activationRequestFrame renders the hub's request of the self-test of
// challenge for quorum, under attemptID until deadline.
func activationRequestFrame(
	challenge []byte, attemptID ids.AttemptID, quorum []ids.SignerID, deadline int64,
) *relayv1.HubFrame {
	attempt := attemptID.UUID()

	members := make([][]byte, 0, len(quorum))
	for _, member := range quorum {
		id := member.UUID()
		members = append(members, id[:])
	}

	wire := &relayv1.HubFrame{}
	wire.SetActivationRequest(relayv1.ActivationRequest_builder{
		ChallengeCanonical: challenge, AttemptId: attempt[:], QuorumSignerIds: members,
		AttemptDeadlineUnixMs: new(deadline),
	}.Build())

	return wire
}

// tryChallenge is a fresh challenge of the self-test of the try of
// manifest under attemptID, as an honest hub names it: the try's account,
// manifest hash and key epoch, and the base certificate's key.
func tryChallenge(
	t *testing.T, world *transfertest.World, manifest artifacts.AccountManifest, attemptID ids.AttemptID,
) *artifacts.ActivationChallenge {
	t.Helper()

	nonce := make([]byte, 32)
	_, err := rand.Read(nonce)
	require.NoError(t, err)

	return &artifacts.ActivationChallenge{
		Version: artifacts.ActivationChallengeVersion, AccountID: world.Account.ID.UUID(),
		AccountManifestHash: manifest.Hash(), KeyEpoch: manifest.KeyEpoch, AttemptID: attemptID.UUID(),
		PublicKey: world.Account.Certificate.PublicKey, Nonce: nonce,
	}
}

// quorumsWith are the target's minimal quorums that contain party, each in
// id order, as the hub sends them.
func quorumsWith(t *testing.T, world *transfertest.World, party *transfertest.Party) [][]ids.SignerID {
	t.Helper()

	minimal, err := world.Current.AccessRule.MinimalQuorums()
	require.NoError(t, err)

	var quorums [][]ids.SignerID

	for _, quorum := range minimal {
		if !slices.Contains(quorum, party.ID.UUID()) {
			continue
		}

		members := make([]ids.SignerID, len(quorum))
		for i, member := range quorum {
			members[i] = ids.SignerID(member)
		}

		slices.SortFunc(members, ids.SignerID.Compare)
		quorums = append(quorums, members)
	}

	return quorums
}

// keyAttestationOnTheWire is the key attestation frame carries, verified
// under party's identity key and the profile of the account's suite, and
// checked to name the try's account and the base certificate.
func keyAttestationOnTheWire(
	t *testing.T, world *transfertest.World, party *transfertest.Party, frame *relayv1.SignerFrame,
) *artifacts.KeyAttestation {
	t.Helper()

	wire := frame.GetKeyAttestation()

	decoded, err := artifacts.DecodeKeyAttestation(wire.GetCanonical())
	require.NoError(t, err)

	decoded.IdentitySignature = bytes.Clone(wire.GetIdentitySignature())

	profile, known := keyprofile.For(world.Account.Manifest.Protocol.Suite)
	require.True(t, known)
	require.NoError(t, decoded.Verify(party.Identity.IdentityPublicKey, profile),
		"the key attestation is not party %s's", party.ID)
	require.Equal(t, party.ID.UUID(), decoded.SignerID)
	require.Equal(t, world.Account.ID.UUID(), decoded.AccountID)
	require.Equal(t, world.Account.Certificate.Hash(), decoded.BaseCertificateHash)
	require.Equal(t, world.Account.Certificate.PublicKey, decoded.PublicKey)

	return decoded
}

// A self-test request that overtakes the manifest of its try is not one a
// node can judge yet: through the session of a holder that keeps its seat,
// the request before the manifest gets no frame, and the same request
// after the manifest is answered with the holder's activation attestation
// once the quorum's session ran.
//
//nolint:paralleltest // shares the process environment with the other database tests here.
func TestASelfTestRequestAheadOfItsManifestIsAnsweredOnRepeat(t *testing.T) {
	world := transfertest.NewWorld(t, backuptest.AnyTwo, transfertest.LayoutTwo)
	a, b, lost := world.Parties[0], world.Parties[1], world.Parties[2]
	world.Replace(t, lost)

	hub := newWireHub(t, a, b)
	manifest := world.Manifest(1)
	quorum := sortedSigners(a.ID, b.ID)

	selfTest := ids.AttemptID(uuid.Must(uuid.NewV7()))
	challenge := tryChallenge(t, world, manifest, selfTest)
	deadline := time.Now().Add(2 * time.Minute)

	early := hub.relayOf(a.ID)
	early.Send(t, activationRequestFrame(challenge.Canonical(), selfTest, quorum, deadline.UnixMilli()))

	// An answer would follow the request's judgement at once; the wait
	// covers it many times over.
	requireOnlyQuiet(t, early, quietWait)
	require.Zero(t, rowCount(t, a, "SELECT count(*) FROM transfer_self_tests"), "a request ahead of its try left a row")

	tryAttempt := ids.AttemptID(uuid.Must(uuid.NewV7()))

	for _, kept := range []*transfertest.Party{a, b} {
		relay := hub.relayOf(kept.ID)
		relay.Send(t, transferManifestFrame(manifest, tryAttempt, world.Account.Certificate.KeyEpoch,
			time.Now().Add(10*time.Minute).UnixMilli()))
		awaitOnlySignerFrame(t, relay, (*relayv1.SignerFrame).HasKeyAttestation)
	}

	answers := hub.selfTest(t, challenge, quorum, deadline)

	attestation, err := artifacts.DecodeActivationAttestation(answers[a.ID].GetCanonical())
	require.NoError(t, err)

	attestation.IdentitySignature = bytes.Clone(answers[a.ID].GetIdentitySignature())
	require.NoError(t, attestation.Verify(a.Identity.IdentityPublicKey))
	require.Equal(t, challenge.Hash(), attestation.ChallengeHash, "the repeat was answered for another challenge")
	require.Equal(t, selfTest.UUID(), attestation.AttemptID)

	requireSameSession(t, early, hub.sessions[a.ID])
}
