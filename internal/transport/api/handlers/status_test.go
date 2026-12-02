package handlers_test

// The parity floor for the status operation: one
// test pinning the read's primary path — identity, settings and pairing each
// answer, and the projection assembles them into the contract's status. The
// name projections' nil handling is status.go's own, read side of the
// settings service; the pairing state's pending arm is
// hubPairingState's, covered through the pairing surfaces' own tests.

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/transport/api/handlers"
	"github.com/vilna-io/vks-signer/internal/view"
)

// stubIdentity is the public half of this signer's process identity, as the
// status read assembles it.
type stubIdentity struct {
	identity domainsigner.Identity
}

func (s stubIdentity) Metadata(context.Context) (domainsigner.Identity, error) {
	return s.identity, nil
}

// TestHandler_GetStatus pins the read's primary path: the three reads reach
// their services and the assembled projection answers with this signer's id,
// its fingerprints, the settings row's name and the Hub's answer about it,
// and the ready lifecycle — every read made per request, nothing cached.
func TestHandler_GetStatus(t *testing.T) {
	t.Parallel()

	signerID := uuid.MustParse("01993c3c-0000-7000-8000-000000000951")
	service := &stubIdentity{identity: domainsigner.Identity{
		SignerID:              ids.SignerIDFromUUID(signerID),
		IdentityFingerprint:   identity.Fingerprint("sha256:" + hex32(0xb1)),
		EncryptionFingerprint: identity.Fingerprint("sha256:" + hex32(0xb2)),
	}}
	named := view.Settings{Name: "signer-01", HubName: "hub-01", HubNameStatus: "accepted"}
	handler := handlers.NewHandler(handlers.Dependencies{
		Identity:  service,
		Pairing:   &stubPairingService{state: pairing.StateUnpaired},
		Settings:  &stubSettingsWrites{row: named},
		Lifecycle: handlers.NewLifecycle(),
	})

	answer, err := handler.GetStatus(t.Context(), oas.GetStatusParams{})
	require.NoError(t, err)

	got, ok := answer.(*oas.StatusResponse)
	require.True(t, ok, "unexpected response %T", answer)
	require.Equal(t, signerID, got.Item.SignerID)
	require.Equal(t, oas.Fingerprint("sha256:"+hex32(0xb1)), got.Item.IdentityFingerprint)
	require.Equal(t, "signer-01", got.Item.Name)
	require.Equal(t, oas.HubNameStatusAccepted, got.Item.HubNameStatus)
	require.Equal(t, oas.HubPairingStateUnpaired, got.Item.PairingState)
	require.Equal(t, oas.APIStateReady, got.Item.State)
}
