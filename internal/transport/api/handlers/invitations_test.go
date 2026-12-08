package handlers_test

// The parity floor for the invitation operations:
// one test named TestHandler_<Operation> per contract operation, each pinning
// only the operation's primary decode -> one application call -> encode path.
// The refusal ladders these two decision routes share are
// TestEveryDecisionConflictIsTypedRatherThanAHandlerError's, over the mapping
// functions themselves; the state filter's database-side meaning is the
// invitation file's own (invitations.go) and the storage layer's tests.

import (
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/transport/api/handlers"
	"github.com/vilna-io/vks-signer/internal/view"
)

// TestHandler_GetInvitation pins the read's primary path: an invitation is a
// vault still awaiting its decision, so the stored row comes back when its
// state is the invited one.
func TestHandler_GetInvitation(t *testing.T) {
	t.Parallel()

	invitationID := uuid.MustParse("01993c3c-0000-7000-8000-000000000721")
	service := &stubVaults{item: parityVault(invitationID, string(vault.StateInvited))}
	handler := handlers.NewHandler(handlers.Dependencies{Vaults: service})

	answer, err := handler.GetInvitation(t.Context(),
		oas.GetInvitationParams{InvitationID: invitationID})
	require.NoError(t, err)

	got, ok := answer.(*oas.VaultResponse)
	require.True(t, ok, "unexpected response %T", answer)
	require.Equal(t, invitationID, got.Item.VaultID)
	require.Equal(t, oas.VaultStateInvited, got.Item.State)
}

// TestHandler_ListInvitations pins the collection's primary path, including
// the one thing that makes it a different endpoint from the vault list: the
// service is asked for the invited state, so the page and the total are both
// decided over that slice.
func TestHandler_ListInvitations(t *testing.T) {
	t.Parallel()

	service := &stubVaults{
		items: []view.VaultView{parityVault(uuid.Must(uuid.NewV7()), string(vault.StateInvited))},
		pager: parityPager(t),
	}
	handler := handlers.NewHandler(handlers.Dependencies{Vaults: service})

	answer, err := handler.ListInvitations(t.Context(), oas.ListInvitationsParams{})
	require.NoError(t, err)

	got, ok := answer.(*oas.ListInvitationsResponse)
	require.True(t, ok, "unexpected response %T", answer)
	require.Len(t, got.Items, 1)
	require.Equal(t, int64(parityTotal), got.Pager.Total)
	require.Equal(t, []string{string(vault.StateInvited)}, service.filtered,
		"the invitation list must ask for the invited state alone")
}

// TestHandler_AcceptInvitation and TestHandler_RejectInvitation pin the two
// decision routes' primary paths: the route fixes the verdict, the path's id
// reaches the service beside it, and the committed row comes back as the
// response's item.
func TestHandler_AcceptInvitation(t *testing.T) {
	t.Parallel()

	invitationID := uuid.MustParse("01993c3c-0000-7000-8000-000000000722")
	decided := parityVault(invitationID, string(vault.StateAccepted))
	service := &stubVaults{decided: decided}
	handler := handlers.NewHandler(handlers.Dependencies{Vaults: service})

	answer, err := handler.AcceptInvitation(t.Context(),
		oas.AcceptInvitationParams{InvitationID: invitationID})
	require.NoError(t, err)

	got, ok := answer.(*oas.VaultResponse)
	require.True(t, ok, "unexpected response %T", answer)
	require.Equal(t, invitationID, got.Item.VaultID)
	require.Equal(t, []string{string(vault.DecisionAccepted)}, service.verdicts,
		"the accept route must commit the accepted verdict")
}

func TestHandler_RejectInvitation(t *testing.T) {
	t.Parallel()

	invitationID := uuid.MustParse("01993c3c-0000-7000-8000-000000000723")
	decided := parityVault(invitationID, string(vault.StateRejected))
	service := &stubVaults{decided: decided}
	handler := handlers.NewHandler(handlers.Dependencies{Vaults: service})

	answer, err := handler.RejectInvitation(t.Context(),
		oas.RejectInvitationParams{InvitationID: invitationID})
	require.NoError(t, err)

	got, ok := answer.(*oas.VaultResponse)
	require.True(t, ok, "unexpected response %T", answer)
	require.Equal(t, invitationID, got.Item.VaultID)
	require.Equal(t, []string{string(vault.DecisionRejected)}, service.verdicts,
		"the reject route must commit the rejected verdict")
}
