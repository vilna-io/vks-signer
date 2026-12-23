package handlers_test

// The parity floor for the vault operations, plus
// the one vault-port stub this package's parity tests share: the invitation
// surface is the same aggregate seen through a state filter, so
// invitations_test.go composes the same stub.

import (
	"context"
	"testing"
	"time"

	"github.com/gokern/paging"
	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/app/vaultservice"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/transport/api/handlers"
	"github.com/vilna-io/vks-signer/internal/view"
)

// parityVault is one projected vault: the smallest rule the contract spells
// (one required signer, one optional, threshold 1) with the roster the
// projection derives its required-ness from.
func parityVault(vaultID uuid.UUID) view.VaultView {
	owner := uuid.MustParse("01993c3c-0000-7000-8000-000000000701")
	limits := uuid.MustParse("01993c3c-0000-7000-8000-000000000702")

	return view.VaultView{
		VaultID:   vaultID,
		State:     "accepted",
		VaultHash: "sha256:" + hex32(0x71),
		Participants: []view.VaultParticipantView{
			{
				SignerID:              owner,
				Seat:                  "urn:vks:signer:" + owner.String(),
				Required:              true,
				IdentityFingerprint:   "sha256:" + hex32(0x81),
				EncryptionFingerprint: "sha256:" + hex32(0x82),
			},
			{
				SignerID:              limits,
				Seat:                  "urn:vks:signer:" + limits.String(),
				Required:              false,
				IdentityFingerprint:   "sha256:" + hex32(0x83),
				EncryptionFingerprint: "sha256:" + hex32(0x84),
			},
		},
		AccessRule: view.VaultAccessRuleView{
			RequiredSignerIDs:   []uuid.UUID{owner},
			AdditionalSignerIDs: []uuid.UUID{limits},
			ThresholdK:          1,
		},
		ReceivedAt: time.Unix(1_700_000_100, 0).UTC(),
		ExpiresAt:  time.Unix(1_700_000_400, 0).UTC(),
	}
}

// stubVaults is the vault port as the vault and invitation parity tests see
// it: Find answers one canned vault, ListAndCount one canned page, the
// invitation reads one canned invitation and page, and the two decisions
// record what they were given and answer the decided invitation.
type stubVaults struct {
	item        view.VaultView
	items       []view.VaultView
	invitation  view.InvitationView
	invitations []view.InvitationView
	findErr     error
	pager       paging.PagerParams
	decided     view.InvitationView
	asked       uuid.UUID
	accepted    []vaultservice.AcceptDTO
	rejected    []uuid.UUID
	revoked     []vaultservice.RevokeDTO
	confirmed   []vaultservice.ConfirmRemovalDTO
	filtered    []string
	sorted      paging.SortField
}

func (s *stubVaults) Find(_ context.Context, _ auth.Principal, vaultID ids.VaultID) (vaultservice.FindResp, error) {
	s.asked = vaultID.UUID()

	return vaultservice.FindResp{Item: s.item}, nil
}

func (s *stubVaults) ListAndCount(
	_ context.Context,
	_ auth.Principal,
	dto vaultservice.ListDTO,
) (vaultservice.ListAndCountResp, error) {
	if len(dto.Filter.States) == 0 {
		s.filtered = append(s.filtered, "")
	} else {
		s.filtered = append(s.filtered, dto.Filter.States...)
	}

	return vaultservice.ListAndCountResp{Items: s.items, Pager: s.pager, Total: parityTotal}, nil
}

func (s *stubVaults) FindInvitation(
	_ context.Context,
	_ auth.Principal,
	id ids.InvitationID,
) (vaultservice.InvitationResp, error) {
	s.asked = id.UUID()

	if s.findErr != nil {
		return vaultservice.InvitationResp{}, s.findErr
	}

	return vaultservice.InvitationResp{Item: s.invitation}, nil
}

func (s *stubVaults) ListInvitations(
	_ context.Context,
	_ auth.Principal,
	dto vaultservice.ListDTO,
) (vaultservice.ListInvitationsResp, error) {
	s.filtered = append(s.filtered, dto.Filter.States...)
	s.sorted = dto.Pagination.SortBy

	return vaultservice.ListInvitationsResp{Items: s.invitations, Pager: s.pager, Total: parityTotal}, nil
}

func (s *stubVaults) AcceptInvitation(
	_ context.Context,
	_ auth.Principal,
	dto vaultservice.AcceptDTO,
) (vaultservice.InvitationResp, error) {
	s.accepted = append(s.accepted, dto)

	return vaultservice.InvitationResp{Item: s.decided}, nil
}

func (s *stubVaults) RejectInvitation(
	_ context.Context,
	_ auth.Principal,
	id ids.InvitationID,
) (vaultservice.InvitationResp, error) {
	s.rejected = append(s.rejected, id.UUID())

	return vaultservice.InvitationResp{Item: s.decided}, nil
}

func (s *stubVaults) RevokeInvitation(
	_ context.Context,
	_ auth.Principal,
	dto vaultservice.RevokeDTO,
) (vaultservice.InvitationResp, error) {
	s.revoked = append(s.revoked, dto)

	if s.findErr != nil {
		return vaultservice.InvitationResp{}, s.findErr
	}

	return vaultservice.InvitationResp{Item: s.decided}, nil
}

func (s *stubVaults) ConfirmRemoval(
	_ context.Context,
	_ auth.Principal,
	dto vaultservice.ConfirmRemovalDTO,
) (vaultservice.FindResp, error) {
	s.confirmed = append(s.confirmed, dto)

	if s.findErr != nil {
		return vaultservice.FindResp{}, s.findErr
	}

	return vaultservice.FindResp{Item: s.item}, nil
}

// TestHandler_GetVault pins the read's primary path: the route's uuid reaches
// the service as the typed vault id and the stored row comes back as the
// response's item with its own roster and rule.
func TestHandler_GetVault(t *testing.T) {
	t.Parallel()

	vaultID := uuid.MustParse("01993c3c-0000-7000-8000-000000000711")
	service := &stubVaults{item: parityVault(vaultID)}
	handler := handlers.New(handlers.Dependencies{Vaults: service})

	answer, err := handler.GetVault(t.Context(), oas.GetVaultParams{VaultID: vaultID})
	require.NoError(t, err)

	got, ok := answer.(*oas.VaultResponse)
	require.True(t, ok, "unexpected response %T", answer)

	require.Equal(t, vaultID, service.asked,
		"the route's uuid did not reach the service as the typed vault id")
	require.Equal(t, vaultID, got.Item.VaultID)
	require.Len(t, got.Item.Participants, 2)
	require.Equal(t, int64(1), got.Item.AccessRule.ThresholdK)
}

// TestHandler_ListVaults pins the collection's primary path, including the
// filter the surface imposes: the whole collection is the empty state, which
// is what distinguishes this read from the invitation list.
func TestHandler_ListVaults(t *testing.T) {
	t.Parallel()

	service := &stubVaults{
		items: []view.VaultView{parityVault(uuid.Must(uuid.NewV7()))},
		pager: parityPager(t),
	}
	handler := handlers.New(handlers.Dependencies{Vaults: service})

	answer, err := handler.ListVaults(t.Context(), oas.ListVaultsParams{})
	require.NoError(t, err)

	got, ok := answer.(*oas.ListVaultsResponse)
	require.True(t, ok, "unexpected response %T", answer)
	require.Len(t, got.Items, 1)
	require.Equal(t, int64(parityTotal), got.Pager.Total)
	require.Equal(t, []string{""}, service.filtered,
		"the vault list must ask for the whole collection, not a state filter")
}

// TestHandler_ConfirmVaultRemoval pins the confirmation's primary path:
// the route's vault id and the hash the managers entered reach the service
// as they were sent, and the vault comes back as the response's item. A
// vault the node does not hold is 404 under the vault's own code.
func TestHandler_ConfirmVaultRemoval(t *testing.T) {
	t.Parallel()

	vaultID := uuid.MustParse("01993c3c-0000-7000-8000-000000000712")
	service := &stubVaults{item: parityVault(vaultID)}
	handler := handlers.New(handlers.Dependencies{Vaults: service})

	answer, err := handler.ConfirmVaultRemoval(t.Context(),
		&oas.ConfirmRemovalRequest{VaultHash: oas.Hash("sha256:" + hex32(0x71))},
		oas.ConfirmVaultRemovalParams{VaultID: vaultID})
	require.NoError(t, err)

	got, ok := answer.(*oas.VaultResponse)
	require.True(t, ok, "unexpected response %T", answer)
	require.Equal(t, vaultID, got.Item.VaultID)
	require.Equal(t, []vaultservice.ConfirmRemovalDTO{{VaultID: vaultID, VaultHash: "sha256:" + hex32(0x71)}},
		service.confirmed)

	missing := &stubVaults{findErr: werr.Wrapf(errorz.VaultNotFound, "no such vault")}
	answer, err = handlers.New(handlers.Dependencies{Vaults: missing}).ConfirmVaultRemoval(t.Context(),
		&oas.ConfirmRemovalRequest{VaultHash: oas.Hash("sha256:" + hex32(0x71))},
		oas.ConfirmVaultRemovalParams{VaultID: vaultID})
	require.NoError(t, err)

	notFound, ok := answer.(*oas.NotFoundProblem)
	require.True(t, ok, "unexpected response %T", answer)
	require.Equal(t, "vault.not_found", notFound.Code)
}
