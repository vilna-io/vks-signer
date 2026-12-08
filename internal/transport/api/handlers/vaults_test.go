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
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/app/vaultservice"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/transport/api/handlers"
	"github.com/vilna-io/vks-signer/internal/view"
)

// parityVault is one projected vault: the smallest rule the contract spells
// (one required signer, one optional, threshold 1) with the roster the
// projection derives its required-ness from.
func parityVault(vaultID uuid.UUID, state string) view.VaultView {
	owner := uuid.MustParse("01993c3c-0000-7000-8000-000000000701")
	limits := uuid.MustParse("01993c3c-0000-7000-8000-000000000702")

	return view.VaultView{
		VaultID:   vaultID,
		State:     state,
		VaultHash: "sha256:" + hex32(0x71),
		Participants: []view.VaultParticipantView{
			{
				SignerID:              owner,
				Required:              true,
				IdentityFingerprint:   "sha256:" + hex32(0x81),
				EncryptionFingerprint: "sha256:" + hex32(0x82),
			},
			{
				SignerID:              limits,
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
// it: Find answers one canned row, ListAndCount one canned page, Decide
// records the verdict it was given and answers the decided row.
type stubVaults struct {
	item     view.VaultView
	items    []view.VaultView
	pager    paging.PagerParams
	decided  view.VaultView
	asked    uuid.UUID
	verdicts []string
	filtered []string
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

func (s *stubVaults) DecideAuthenticated(
	_ context.Context,
	_ auth.Principal,
	dto vaultservice.DecideDTO,
) (vaultservice.DecideResp, error) {
	s.asked = dto.VaultID
	s.verdicts = append(s.verdicts, dto.Decision)

	return vaultservice.DecideResp{Item: s.decided}, nil
}

// TestHandler_GetVault pins the read's primary path: the route's uuid reaches
// the service as the typed vault id and the stored row comes back as the
// response's item with its own roster and rule.
func TestHandler_GetVault(t *testing.T) {
	t.Parallel()

	vaultID := uuid.MustParse("01993c3c-0000-7000-8000-000000000711")
	service := &stubVaults{item: parityVault(vaultID, "accepted")}
	handler := handlers.NewHandler(handlers.Dependencies{Vaults: service})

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
		items: []view.VaultView{parityVault(uuid.Must(uuid.NewV7()), "accepted")},
		pager: parityPager(t),
	}
	handler := handlers.NewHandler(handlers.Dependencies{Vaults: service})

	answer, err := handler.ListVaults(t.Context(), oas.ListVaultsParams{})
	require.NoError(t, err)

	got, ok := answer.(*oas.ListVaultsResponse)
	require.True(t, ok, "unexpected response %T", answer)
	require.Len(t, got.Items, 1)
	require.Equal(t, int64(parityTotal), got.Pager.Total)
	require.Equal(t, []string{""}, service.filtered,
		"the vault list must ask for the whole collection, not a state filter")
}

func (s *stubVaults) FindInvitation(
	ctx context.Context,
	p auth.Principal,
	id ids.VaultID,
) (vaultservice.FindResp, error) {
	return s.Find(ctx, p, id)
}

func (s *stubVaults) ListInvitations(
	ctx context.Context,
	p auth.Principal,
	dto vaultservice.ListDTO,
) (vaultservice.ListAndCountResp, error) {
	return s.ListAndCount(ctx, p, dto)
}
