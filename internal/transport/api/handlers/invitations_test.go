package handlers_test

// The parity floor for the invitation operations:
// one test named TestHandler_<Operation> per contract operation, each pinning
// only the operation's primary decode -> one application call -> encode path.
// The refusal ladders the two decision routes share are
// TestEveryDecisionConflictIsTypedRatherThanAHandlerError's, over the mapping
// functions themselves; the shown state and its filter are the storage
// layer's and the application layer's own tests.

import (
	"testing"

	"github.com/gokern/null"
	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/app/vaultservice"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/transport/api/handlers"
	"github.com/vilna-io/vks-signer/internal/view"
)

// parityInvitation is one projected invitation to a later version.
func parityInvitation(invitationID uuid.UUID, state string) view.InvitationView {
	vaultID := uuid.MustParse("01993c3c-0000-7000-8000-000000000731")
	member := parityVault(vaultID).Participants[0]

	return view.InvitationView{
		InvitationID: invitationID, Kind: string(vault.InvitationKindReplacement), VaultID: vaultID, Sequence: 1,
		VaultHash: "sha256:" + hex32(0x72), PreviousVaultHash: "sha256:" + hex32(0x71), State: state,
		Seats:                       []view.InvitationSeatView{{Seat: member.Seat, Required: true, Holder: member}},
		RemovedParticipants:         []uuid.UUID{},
		Warnings:                    []view.InvitationWarningView{},
		AccountsLosingSigning:       []uuid.UUID{},
		AccountsLosingRestorability: []uuid.UUID{uuid.MustParse("01993c3c-0000-7000-8000-000000000732")},
		AccountsAtRiskHash:          "sha256:" + hex32(0x73),
		AccessRule:                  parityVault(vaultID).AccessRule,
	}
}

// TestHandler_GetInvitation pins the read's primary path: the route's id
// reaches the service as the typed invitation id and the invitation comes
// back in whatever state it is; an id no invitation carries is 404 under the
// invitation's own code.
func TestHandler_GetInvitation(t *testing.T) {
	t.Parallel()

	invitationID := uuid.MustParse("01993c3c-0000-7000-8000-000000000721")
	service := &stubVaults{invitation: parityInvitation(invitationID, string(vault.ShownStateFinal))}
	handler := handlers.New(handlers.Dependencies{Vaults: service})

	answer, err := handler.GetInvitation(t.Context(), oas.GetInvitationParams{InvitationID: invitationID})
	require.NoError(t, err)

	got, ok := answer.(*oas.InvitationResponse)
	require.True(t, ok, "unexpected response %T", answer)
	require.Equal(t, invitationID, service.asked)
	require.Equal(t, invitationID, got.Item.InvitationID)
	require.Equal(t, oas.InvitationState("final"), got.Item.State)
	require.Equal(t, "replacement", got.Item.Kind)
	require.Equal(t, []uuid.UUID{uuid.MustParse("01993c3c-0000-7000-8000-000000000732")},
		got.Item.AccountsLosingRestorability)
	require.Equal(t, int64(1), got.Item.AccountsLosingRestorabilityCount)
	require.Equal(t, oas.Hash("sha256:"+hex32(0x73)), got.Item.AccountsAtRiskHash)

	missing := &stubVaults{findErr: werr.Wrapf(errorz.InvitationNotFound, "no such invitation")}
	answer, err = handlers.New(handlers.Dependencies{Vaults: missing}).GetInvitation(t.Context(),
		oas.GetInvitationParams{InvitationID: invitationID})
	require.NoError(t, err)

	notFound, ok := answer.(*oas.NotFoundProblem)
	require.True(t, ok, "unexpected response %T", answer)
	require.Equal(t, "invitation.not_found", notFound.Code)
}

// TestHandler_ListInvitations pins the collection's primary path: the shown
// states the request names reach the service, and the page comes back with
// its total.
func TestHandler_ListInvitations(t *testing.T) {
	t.Parallel()

	service := &stubVaults{
		invitations: []view.InvitationView{parityInvitation(uuid.Must(uuid.NewV7()), "pending")},
		pager:       parityPager(t),
	}
	handler := handlers.New(handlers.Dependencies{Vaults: service})

	answer, err := handler.ListInvitations(t.Context(), oas.ListInvitationsParams{
		State: []oas.InvitationStatesItem{oas.InvitationStatesItemPending, oas.InvitationStatesItemWithdrawn},
		Sort:  oas.NewOptInvitationSort(oas.InvitationSortMinusExpiresAt),
	})
	require.NoError(t, err)

	got, ok := answer.(*oas.ListInvitationsResponse)
	require.True(t, ok, "unexpected response %T", answer)
	require.Len(t, got.Items, 1)
	require.Nil(t, got.Items[0].AccountsLosingRestorability, "a line of the list carries no ids")
	require.Equal(t, int64(1), got.Items[0].AccountsLosingRestorabilityCount)
	require.Equal(t, oas.Hash("sha256:"+hex32(0x73)), got.Items[0].AccountsAtRiskHash)
	require.Equal(t, int64(parityTotal), got.Pager.Total)
	require.Equal(t, []string{"pending", "withdrawn"}, service.filtered)
	require.Equal(t, "-expires_at", string(service.sorted))
}

// TestHandler_AcceptInvitation and TestHandler_RejectInvitation pin the two
// decision routes' primary paths: the path's id reaches the service of the
// route's own verdict, an acceptance's confirmations reach it as the
// managers sent them -- a list or a hash left out is not one sent -- and the
// decided invitation comes back as the response's item.
func TestHandler_AcceptInvitation(t *testing.T) {
	t.Parallel()

	invitationID := uuid.MustParse("01993c3c-0000-7000-8000-000000000722")
	removed := uuid.MustParse("01993c3c-0000-7000-8000-000000000724")
	service := &stubVaults{decided: parityInvitation(invitationID, string(vault.ShownStateAccepted))}
	handler := handlers.New(handlers.Dependencies{Vaults: service})

	answer, err := handler.AcceptInvitation(t.Context(),
		oas.NewOptAcceptInvitationRequest(oas.AcceptInvitationRequest{
			VersionHashConfirmed:         oas.NewOptHash(oas.Hash("sha256:" + hex32(0x72))),
			NewHoldersConfirmed:          oas.NewOptBool(true),
			RemovedParticipantsConfirmed: []uuid.UUID{removed},
			AccountsAtRiskHash:           oas.NewOptHash(oas.Hash("sha256:" + hex32(0x73))),
		}),
		oas.AcceptInvitationParams{InvitationID: invitationID})
	require.NoError(t, err)

	got, ok := answer.(*oas.InvitationResponse)
	require.True(t, ok, "unexpected response %T", answer)
	require.Equal(t, invitationID, got.Item.InvitationID)
	require.Equal(t, []vaultservice.AcceptDTO{{
		InvitationID: invitationID,
		Body: &vaultservice.AcceptBody{
			VersionHashConfirmed: "sha256:" + hex32(0x72), NewHoldersConfirmed: true,
			RemovedConfirmed: null.From([]uuid.UUID{removed}), AtRiskHash: null.From("sha256:" + hex32(0x73)),
		},
	}}, service.accepted)

	_, err = handler.AcceptInvitation(t.Context(),
		oas.NewOptAcceptInvitationRequest(oas.AcceptInvitationRequest{NewHoldersConfirmed: oas.NewOptBool(true)}),
		oas.AcceptInvitationParams{InvitationID: invitationID})
	require.NoError(t, err)
	require.Equal(t, &vaultservice.AcceptBody{
		VersionHashConfirmed: "", NewHoldersConfirmed: true,
		RemovedConfirmed: null.Null[[]uuid.UUID]{}, AtRiskHash: null.Null[string]{},
	}, service.accepted[1].Body, "a list or a hash left out reached the service as one sent")

	_, err = handler.AcceptInvitation(t.Context(), oas.OptAcceptInvitationRequest{},
		oas.AcceptInvitationParams{InvitationID: invitationID})
	require.NoError(t, err)
	require.Nil(t, service.accepted[2].Body, "no body reached the service as one")
	require.Empty(t, service.rejected)
}

func TestHandler_RejectInvitation(t *testing.T) {
	t.Parallel()

	invitationID := uuid.MustParse("01993c3c-0000-7000-8000-000000000723")
	service := &stubVaults{decided: parityInvitation(invitationID, string(vault.ShownStateRejected))}
	handler := handlers.New(handlers.Dependencies{Vaults: service})

	answer, err := handler.RejectInvitation(t.Context(),
		oas.RejectInvitationParams{InvitationID: invitationID})
	require.NoError(t, err)

	got, ok := answer.(*oas.InvitationResponse)
	require.True(t, ok, "unexpected response %T", answer)
	require.Equal(t, invitationID, got.Item.InvitationID)
	require.Equal(t, []uuid.UUID{invitationID}, service.rejected, "the reject route must commit a rejection")
	require.Empty(t, service.accepted)
}

// TestHandler_RevokeInvitation pins the revocation's primary path: the
// path's id and the managers' confirmation reach the service as they were
// sent, and the invitation comes back as the response's item.
func TestHandler_RevokeInvitation(t *testing.T) {
	t.Parallel()

	invitationID := uuid.MustParse("01993c3c-0000-7000-8000-000000000725")
	service := &stubVaults{decided: parityInvitation(invitationID, string(vault.ShownStateWithdrawn))}
	handler := handlers.New(handlers.Dependencies{Vaults: service})

	answer, err := handler.RevokeInvitation(t.Context(),
		&oas.RevokeInvitationRequest{ParticipantsChecked: true},
		oas.RevokeInvitationParams{InvitationID: invitationID})
	require.NoError(t, err)

	got, ok := answer.(*oas.InvitationResponse)
	require.True(t, ok, "unexpected response %T", answer)
	require.Equal(t, invitationID, got.Item.InvitationID)
	require.Equal(t, oas.InvitationState("withdrawn"), got.Item.State)

	_, err = handler.RevokeInvitation(t.Context(),
		&oas.RevokeInvitationRequest{ParticipantsChecked: false},
		oas.RevokeInvitationParams{InvitationID: invitationID})
	require.NoError(t, err)
	require.Equal(t, []vaultservice.RevokeDTO{
		{InvitationID: invitationID, ParticipantsChecked: true},
		{InvitationID: invitationID, ParticipantsChecked: false},
	}, service.revoked)
	require.Empty(t, service.accepted)
	require.Empty(t, service.rejected)
}
