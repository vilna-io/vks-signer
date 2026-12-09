package handlers_test

// The parity floor for the status operation: one test pinning the read's
// primary path — the application's assembled status is spelled as the
// contract's. The assembly is statusservice's own, and the pairing state's
// pending arm is the encoder's.

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/app/statusservice"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/transport/api/handlers"
)

// stubStatusService answers the assembled status a test sets.
type stubStatusService struct {
	status statusservice.StatusResp
}

func (s *stubStatusService) Get(context.Context, auth.Principal) (statusservice.StatusResp, error) {
	return s.status, nil
}

// TestHandler_GetStatus pins the read's primary path: the one application call
// answers and the projection carries this signer's id, its fingerprints, the
// name and the Hub's answer about it, and the ready state.
func TestHandler_GetStatus(t *testing.T) {
	t.Parallel()

	signerID := uuid.MustParse("01993c3c-0000-7000-8000-000000000951")
	handler := handlers.NewHandler(handlers.Dependencies{Status: &stubStatusService{status: statusservice.StatusResp{
		Draining:              false,
		SignerID:              signerID,
		IdentityFingerprint:   "sha256:" + hex32(0xb1),
		EncryptionFingerprint: "sha256:" + hex32(0xb2),
		Name:                  "signer-01",
		HubName:               "hub-01",
		HubNameStatus:         "accepted",
		PairingState:          pairing.StateUnpaired,
		PairingPending:        false,
		ObservedAt:            time.Unix(1_700_000_000, 0).UTC(),
	}}})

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
