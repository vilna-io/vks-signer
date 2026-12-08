package handlers_test

// The parity floor for the Hub-pairing operations:
// one test named TestHandler_<Operation> per contract operation, each pinning
// only the operation's primary decode -> one application call -> encode path.
// The projection invariant behind the singleton read is
// TestHubPairingItemAnswersBackendFailureRatherThanPanicking's; the refusal
// ladders of begin and confirm are the pairing.go mappings the root package
// exercises over HTTP.

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/app/pairingservice"
	"github.com/vilna-io/vks-signer/internal/app/settingsservice"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/transport/api/handlers"
	"github.com/vilna-io/vks-signer/internal/view"
)

// parityPending and parityCommitted are the two pairing projections: the
// in-memory attempt a manager confirms, and the committed singleton as
// stored.
func parityPending() view.PendingHubPairingView {
	return view.PendingHubPairingView{
		HubID:               uuid.MustParse("01993c3c-0000-7000-8000-000000000801"),
		IdentityPublicKey:   []byte{0x01, 0x02},
		IdentityFingerprint: "sha256:" + hex32(0x91),
		Challenge:           []byte{0x03, 0x04},
		Endpoint:            "188.166.98.17:9000",
		ExpiresAt:           time.Unix(1_700_000_400, 0).UTC(),
	}
}

func parityCommitted() view.HubPairingView {
	return view.HubPairingView{
		HubID:               uuid.MustParse("01993c3c-0000-7000-8000-000000000801"),
		IdentityPublicKey:   []byte{0x01, 0x02},
		IdentityFingerprint: "sha256:" + hex32(0x91),
		Endpoint:            "188.166.98.17:9000",
		PairedAt:            time.Unix(1_700_000_500, 0).UTC(),
	}
}

// stubPairingService is the whole PairingService surface the pairing parity
// tests see: the singleton read, the one in-memory attempt, and the three
// manager actions, each answering its canned value.
type stubPairingService struct {
	state   pairing.State
	commit  *view.HubPairingView
	pending *view.PendingHubPairingView
	begin   view.PendingHubPairingView
	confirm view.HubPairingView
	cancels int
	tokens  []string
}

func (s *stubPairingService) Status(_ context.Context, _ auth.Principal) (pairingservice.StatusResp, error) {
	return pairingservice.StatusResp{State: s.state, Pending: s.pending != nil}, nil
}

func (s *stubPairingService) Get(_ context.Context, _ auth.Principal) (pairingservice.GetResp, error) {
	return pairingservice.GetResp{State: s.state, Committed: s.commit}, nil
}

func (s *stubPairingService) Pending(_ context.Context, _ auth.Principal) (pairingservice.PendingResp, error) {
	return pairingservice.PendingResp{Item: s.pending}, nil
}

func (s *stubPairingService) BeginAuthenticated(
	_ context.Context,
	_ auth.Principal,
	token string,
) (pairingservice.BeginResp, error) {
	s.tokens = append(s.tokens, token)

	return pairingservice.BeginResp{Item: s.begin}, nil
}

func (s *stubPairingService) ConfirmAuthenticated(
	_ context.Context,
	_ auth.Principal,
) (pairingservice.ConfirmResp, error) {
	return pairingservice.ConfirmResp{Item: s.confirm}, nil
}

func (s *stubPairingService) CancelAuthenticated(_ context.Context, _ auth.Principal) error {
	s.cancels++

	return nil
}

// TestHandler_GetHubPairing pins the singleton read's primary path in its
// unpaired state — the state a fresh install is in, answered as the union's
// unpaired member with no error.
func TestHandler_GetHubPairing(t *testing.T) {
	t.Parallel()

	service := &stubPairingService{state: pairing.StateUnpaired}
	handler := handlers.NewHandler(handlers.Dependencies{Pairing: service})

	answer, err := handler.GetHubPairing(t.Context(), oas.GetHubPairingParams{})
	require.NoError(t, err)

	got, ok := answer.(*oas.HubPairingResponse)
	require.True(t, ok, "unexpected response %T", answer)

	unpaired, ok := got.Item.GetUnpairedHubPairing()
	require.True(t, ok, "the unpaired state answered as %T", got.Item)
	require.Equal(t, oas.UnpairedHubPairingStateUnpaired, unpaired.State)
}

// TestHandler_BeginHubPairing pins the begin route's primary path: the body's
// token crosses to the service once, and the Hub projection a manager
// confirms comes back as the response's item. The unnamed-signer 422 and the
// refusal ladder are beginRefusal's, over the root package's pass.
func TestHandler_BeginHubPairing(t *testing.T) {
	t.Parallel()

	named := settingsservice.OneResp{Item: view.SettingsView{Name: "signer-01", MaxAccounts: 9}}
	pairingService := &stubPairingService{begin: parityPending()}
	handler := handlers.NewHandler(handlers.Dependencies{
		Pairing:  pairingService,
		Settings: &stubSettingsWrites{row: named.Item},
	})

	answer, err := handler.BeginHubPairing(t.Context(),
		&oas.BeginHubPairingRequest{EnrollmentToken: "enrollment-token"}, oas.BeginHubPairingParams{})
	require.NoError(t, err)

	got, ok := answer.(*oas.BeginHubPairingResponse)
	require.True(t, ok, "unexpected response %T", answer)
	require.Equal(t, []string{"enrollment-token"}, pairingService.tokens,
		"the body's token must reach the service unchanged and once")
	require.Equal(t, parityPending().HubID, got.Item.HubID)
}

// TestHandler_ConfirmHubPairing pins the commit route's primary path: the
// bodyless action commits the pending attempt and the committed singleton
// comes back as the response's item.
func TestHandler_ConfirmHubPairing(t *testing.T) {
	t.Parallel()

	service := &stubPairingService{confirm: parityCommitted()}
	handler := handlers.NewHandler(handlers.Dependencies{Pairing: service})

	answer, err := handler.ConfirmHubPairing(t.Context(), oas.ConfirmHubPairingParams{})
	require.NoError(t, err)

	got, ok := answer.(*oas.HubPairingResponse)
	require.True(t, ok, "unexpected response %T", answer)

	paired, ok := got.Item.GetPairedHubPairing()
	require.True(t, ok, "the committed pairing answered as %T", got.Item)
	require.Equal(t, parityCommitted().HubID, paired.HubID)
}

// TestHandler_CancelHubPairing pins the discard route's primary path: the
// bodyless action reaches the service and answers 204, whatever there was to
// cancel.
func TestHandler_CancelHubPairing(t *testing.T) {
	t.Parallel()

	service := &stubPairingService{state: pairing.StateUnpaired}
	handler := handlers.NewHandler(handlers.Dependencies{Pairing: service})

	answer, err := handler.CancelHubPairing(t.Context(), oas.CancelHubPairingParams{})
	require.NoError(t, err)

	_, ok := answer.(*oas.CancelHubPairingNoContent)
	require.True(t, ok, "unexpected response %T", answer)
	require.Equal(t, 1, service.cancels)
}
