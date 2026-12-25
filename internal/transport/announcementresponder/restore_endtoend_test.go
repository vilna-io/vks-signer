package announcementresponder_test

import (
	"bytes"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	coresecp256k1 "github.com/vilna-io/vks-core/secp256k1"
	relayv1 "github.com/vilna-io/vks-proto/vks/relay/v1"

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
	require.Equal(t, attemptID, restored.AttemptID)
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
		try, found, err := tries.Try(t.Context(), accountID, manifest.KeyEpoch)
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
