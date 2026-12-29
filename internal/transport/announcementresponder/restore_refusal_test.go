package announcementresponder_test

import (
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/protocol"
	relayv1 "github.com/vilna-io/vks-proto/vks/relay/v1"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	entrypoint "github.com/vilna-io/vks-signer/internal/entrypoints/signer"
	"github.com/vilna-io/vks-signer/internal/infrastructure/hubclient"
	"github.com/vilna-io/vks-signer/internal/testutil/backuptest"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
	"github.com/vilna-io/vks-signer/internal/testutil/relaytest"
	"github.com/vilna-io/vks-signer/internal/transport/announcementresponder"
	workersannouncementresponder "github.com/vilna-io/vks-signer/internal/workers/announcementresponder"
)

// A restore frame the node refuses reaches the wire as the error frame
// naming its attempt, through the real session: the real gRPC adapter
// against the contract's own relay server, a hello announcing share backups
// and share restore, and the product's backup plane and transfers over a
// real database under the signer process's role. A request whose deadline
// has passed is answered ATTEMPT_EXPIRED, naming the account and the
// attempt, and the refusal is logged once; a request for an account the node
// holds no base of is answered with nothing at all.
//
//nolint:paralleltest // swaps the global zerolog writer.
func TestARefusedRestoreReachesTheWireAsAnErrorFrame(t *testing.T) {
	logs := captureLogs(t)
	relay, self := connectedWithRestores(t)

	accountID := ids.AccountID(uuid.Must(uuid.NewV7()))

	// Both requests name one account, so the strand takes them in the order
	// they were sent: once the second is answered, the first was handled.
	silent := restoreRequestOf(accountID, time.Now().Add(10*time.Minute))
	expired := restoreRequestOf(accountID, time.Now().Add(-time.Minute))

	relay.Send(t, relaytest.ShareRestoreRequestFrame(silent))
	relay.Send(t, relaytest.ShareRestoreRequestFrame(expired))

	refusal := awaitSignerFrame(t, relay, (*relayv1.SignerFrame).HasProtocolError).GetProtocolError()
	require.Equal(t, relayv1.ProtocolErrorCode_PROTOCOL_ERROR_CODE_ATTEMPT_EXPIRED, refusal.GetCode())
	require.Equal(t, accountID.UUID().String(), uuidOf(t, refusal.GetAccountId()))
	require.Equal(t, expired.AttemptID.UUID().String(), uuidOf(t, refusal.GetAttemptId()),
		"the error frame names another attempt than the expired one: the request without a base was answered")

	requireSameSession(t, relay, self)
	require.Equal(t, 1, strings.Count(logs.String(), `"reason":"expired"`), "the refusal was not logged once")
	require.Zero(t, strings.Count(logs.String(), `"reason":"base_not_yet"`), "a request left unanswered was logged")
	require.NoError(t, self.stop(t))
}

// connectedWithRestores is a session of a fresh node over the real adapter,
// its hello announcing share backups and share restore, with the product's
// backup plane and transfers over a database of its own, and its handshake
// against the contract's own server done.
func connectedWithRestores(t *testing.T) (*relaytest.Relay, *harness) {
	t.Helper()

	self := backuptest.NewParties(t, 1)[0]
	database := pgtest.Clone(t)
	announcement := restoreAnnouncement()

	relay, session := connectedWithPlane(t, self, composedBackupPlane(t, database, self, announcement), announcement)

	return relay, session
}

// connectedWithPlane is a session of self over the real adapter with plane
// as its backup plane, its hello announcing announcement, and its handshake
// against the contract's own server done.
func connectedWithPlane(
	t *testing.T, self backuptest.Party, plane *workersannouncementresponder.BackupPlane,
	announcement pairing.Announcement,
) (*relaytest.Relay, *harness) {
	t.Helper()

	return connectedWith(t, self, plane, nil, announcement)
}

// connectedWith is connectedWithPlane with control as the session's control
// reactions; nil leaves the harness's own.
func connectedWith(
	t *testing.T, self backuptest.Party, plane *workersannouncementresponder.BackupPlane,
	control announcementresponder.ControlReactions, announcement pairing.Announcement,
) (*relaytest.Relay, *harness) {
	t.Helper()

	return connectedWithReactions(t, self, sessionReactions{plane: plane, control: control, mpc: nil, drain: nil},
		announcement)
}

// sessionReactions are what a session of connectedWithReactions reaches:
// a nil control, relay plane or drain leaves the harness's own.
type sessionReactions struct {
	plane   *workersannouncementresponder.BackupPlane
	control announcementresponder.ControlReactions
	mpc     announcementresponder.MPCReactions
	drain   announcementresponder.SessionDrain
}

// connectedWithReactions is connectedWith with every reaction reactions
// names.
func connectedWithReactions(
	t *testing.T, self backuptest.Party, reactions sessionReactions, announcement pairing.Announcement,
) (*relaytest.Relay, *harness) {
	t.Helper()

	relay := relaytest.Start(t)

	session := newHarness(t, nil, nil)

	control := reactions.control
	if control == nil {
		control = session.controls
	}

	var mpcReactions announcementresponder.MPCReactions = session.mpc
	if reactions.mpc != nil {
		mpcReactions = reactions.mpc
	}

	var drain announcementresponder.SessionDrain = session.drain
	if reactions.drain != nil {
		drain = reactions.drain
	}

	session.pairings.endpoint = relay.Address()
	session.pairings.appear()

	if reactions.mpc == nil {
		session.expectSession(t)
	}

	session.supervisor = announcementresponder.NewSupervisor(announcementresponder.Dependencies{
		Dialer: entrypoint.NewHubDialer(
			hubclient.NewWithTransport(10*time.Second, endToEndBackends(), relay.Credentials())),
		Pairings:     session.pairings,
		Transactions: &passthroughTransactions{inside: atomic.Int64{}},
		Identity:     announcementresponder.ProvideSessionIdentity(self.Custodian),
		Control:      control,
		MPC:          mpcReactions,
		Drain:        drain,
		Settings:     session.settings,
		Support:      session.support,
		Backup:       announcementresponder.ProvideBackupSessions(reactions.plane),
		Config:       session.config,
		Announcement: announcement,
	}, nil)

	session.outsideTheBubble()
	session.start(t)
	relay.AwaitConnection(t)

	hello := relay.ReceiveHello(t)
	for _, capability := range announcement.Capabilities {
		require.Contains(t, hello.GetCapabilities(), string(capability))
	}

	relay.Send(t, relaytest.HubHelloFrame(session.hub.hello(self.ID, hello.GetHubNonce()).sign(t)))
	session.awaitStatus(t, announcementresponder.StatusConnected)

	return relay, session
}

// restoreRequestOf is a well-formed request for a part of a restore of an
// account the node holds no state of, under a fresh attempt, with deadline.
// Its manifest decodes and names the account; its window is open for an
// hour.
func restoreRequestOf(accountID ids.AccountID, deadline time.Time) pairing.RestoreRequest {
	return pairing.RestoreRequest{
		AccountID: accountID, AttemptID: ids.AttemptID(uuid.Must(uuid.NewV7())),
		Manifest: transferManifestOf(accountID).Canonical(), Seat: "urn:vks:seat:" + uuid.NewString(),
		BackupHash: "sha256:" + strings.Repeat("ab", 32), DeadlineUnixMs: deadline.UnixMilli(),
		IncludeBackup: false, Certificate: nil,
	}
}

// transferManifestOf is a valid account manifest of a transfer of accountID
// at key epoch 1 to a vault version the node does not hold.
func transferManifestOf(accountID ids.AccountID) artifacts.AccountManifest {
	instant := time.Now().UTC()
	descriptor := endToEndBackends()[0]
	scheme, _ := protocol.SchemeOf(descriptor.Suite)

	return artifacts.AccountManifest{
		Version:       artifacts.AccountManifestVersion,
		AccountID:     accountID.UUID(),
		VaultHash:     "sha256:" + strings.Repeat("cd", 32),
		AddressFormat: protocol.AddressFormatEVM,
		Protocol: artifacts.ProtocolBlock{
			Suite: descriptor.Suite, Scheme: scheme, Curve: descriptor.Curve,
			Backend: descriptor.Backend, BackendVersion: descriptor.Version,
		},
		KeyEpoch:        1,
		CreatedAtUnixMs: instant.Add(-time.Minute).UnixMilli(),
		ExpiresAtUnixMs: instant.Add(time.Hour).UnixMilli(),
	}
}

// uuidOf reads an identifier the signer wrote on the wire.
func uuidOf(t *testing.T, raw []byte) string {
	t.Helper()

	value, err := uuid.FromBytes(raw)
	require.NoError(t, err)

	return value.String()
}
