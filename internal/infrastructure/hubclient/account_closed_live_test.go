//nolint:testpackage // exercises the unexported wire decoder at the wire-to-service seam.
package hubclient

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/protocol"
	relayv1 "github.com/vilna-io/vks-proto/vks/relay/v1"

	accountservice "github.com/vilna-io/vks-signer/internal/app/account_service"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
	workersannouncementresponder "github.com/vilna-io/vks-signer/internal/workers/announcement_responder"
)

func accountClosedTestNow() time.Time {
	return time.Date(2026, time.September, 8, 10, 0, 0, 0, time.UTC)
}

type closureAudit struct{}

func (closureAudit) Append(
	context.Context,
	audit.Subject,
	audit.EventType,
	string,
	time.Time,
) (*audit.Event, error) {
	return &audit.Event{}, nil
}

func (a closureAudit) AppendIfLatestDiffers(
	ctx context.Context,
	subject audit.Subject,
	eventType audit.EventType,
	payloadHash string,
	occurredAt time.Time,
) (*audit.Event, error) {
	return a.Append(ctx, subject, eventType, payloadHash, occurredAt)
}

// This is the wire-to-row seam the separate mapping and Close tests cannot
// cover: the Hub's prefixed hash is decoded byte-for-byte, dispatched by the
// real worker, and applied to the bare digest stored in Postgres.
func TestAccountClosedWireFrameRetiresTheStoredAccount(t *testing.T) {
	t.Parallel()

	database := pgtest.New(t, filepath.Join("..", "..", "..", "database", "postgres", "migrations"))
	handle := postgres.NewDatabase(database.Pool(t))
	manager := postgres.NewManager(handle)
	accounts := postgres.NewAccountRepo(handle)
	vaults := postgres.NewVaultRepo(handle)

	accountID := ids.AccountIDFromUUID(uuid.Must(uuid.NewV7()))
	vaultID := ids.VaultIDFromUUID(uuid.Must(uuid.NewV7()))
	now := accountClosedTestNow()
	manifest := artifacts.AccountManifest{
		Version:       artifacts.AccountManifestVersion,
		AccountID:     accountID.UUID(),
		VaultHash:     artifact.Hash([]byte("the account-closed wire seam vault")),
		AddressFormat: protocol.AddressFormatEVM,
		Protocol: artifacts.ProtocolBlock{
			Suite:          protocol.SuiteCBMPCEcdsaMPACv1,
			Scheme:         protocol.SchemeECDSAMPC,
			Curve:          protocol.CurveSecp256k1,
			Backend:        "cb-mpc-go",
			BackendVersion: "cb-mpc/v0.2.1+cb-mpc-go/v0.1.0-beta",
		},
		KeyEpoch:        0,
		CreatedAtUnixMs: now.UnixMilli(),
		ExpiresAtUnixMs: now.Add(time.Hour).UnixMilli(),
	}
	record, err := account.New(vaultID, manifest, now)
	require.NoError(t, err)
	epoch := &account.Epoch{
		AccountID: accountID,
		KeyEpoch:  0,
		State:     account.EpochStatePreparing,
		CreatedAt: now,
		UpdatedAt: now,
	}

	require.NoError(t, manager.Do(t.Context(), func(ctx context.Context) error {
		_, insertErr := vaults.Insert(ctx, &vault.Vault{
			VaultID:    vaultID,
			State:      vault.StateInvited,
			VaultHash:  manifest.VaultHash,
			ReceivedAt: now,
			ExpiresAt:  now.Add(time.Hour),
			CreatedAt:  now,
			UpdatedAt:  now,
		})
		if insertErr != nil {
			return insertErr
		}

		_, insertErr = accounts.Create(ctx, record, epoch)

		return insertErr
	}))

	closer := accountservice.New(accountservice.Dependencies{
		Manager:   manager,
		Accounts:  accounts,
		Materials: postgres.NewMaterialRepo(handle),
		Epochs:    postgres.NewEpochRepo(handle),
		Auditor:   closureAudit{},
		Now:       accountClosedTestNow,
	})
	worker := workersannouncementresponder.New(workersannouncementresponder.Dependencies{Closer: closer})

	wire := &relayv1.HubFrame{}
	wireAccountID := accountID.UUID()
	wire.SetAccountClosed(relayv1.AccountClosed_builder{
		AccountId:           wireAccountID[:],
		AccountManifestHash: []byte(manifest.Hash()),
		Reason:              new("aborted"),
	}.Build())

	decoded, err := decodeHubFrame(wire)
	require.NoError(t, err)
	require.Equal(t, pairing.HubFrameControl, decoded.Kind)

	for range 2 {
		answer, announceErr := worker.Announce(t.Context(), *decoded.Control, nil)
		require.NoError(t, announceErr)
		require.Nil(t, answer)
	}

	stored, err := accounts.GetByAccountID(t.Context(), accountID)
	require.NoError(t, err)
	require.Equal(t, account.StateFailed, stored.State)
	require.Equal(t, "aborted", *stored.FailureCode)
}
