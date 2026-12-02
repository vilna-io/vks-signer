package handlers_test

// The parity floor for the settings operations: one
// test named TestHandler_<Operation> per contract operation, each pinning
// only the operation's primary decode -> one application call -> encode path.
// The unnamed state's 404 and the domain's name-rule refusal are the
// settings.go mappings the root package exercises over HTTP.

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-openapi/signer/oas"

	settingsservice "github.com/vilna-io/vks-signer/internal/app/settings_service"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/transport/api/handlers"
	"github.com/vilna-io/vks-signer/internal/view"
)

// paritySettings is the stored row the settings parity tests see: the name
// this signer announces, the Hub's answer about it, and the ceiling.
func paritySettings() view.Settings {
	return view.Settings{
		Name:          "signer-01",
		HubName:       "hub-01",
		HubNameStatus: "ok",
		MaxAccounts:   9,
		UpdatedAt:     time.Unix(1_700_000_100, 0).UTC(),
	}
}

// stubSettingsWrites is the manager's own settings surface: the read answers
// the canned row, the ceiling write records what it was given, and both
// writes answer the row back — the response always carries the whole stored
// row.
type stubSettingsWrites struct {
	row        view.Settings
	writtenMax int
	maxWrites  int
}

func (s *stubSettingsWrites) Status(_ context.Context, _ auth.Principal) (settingsservice.StatusResp, error) {
	return settingsservice.StatusResp{Name: s.row.Name, HubName: s.row.HubName, HubNameStatus: s.row.HubNameStatus}, nil
}

func (s *stubSettingsWrites) Get(_ context.Context, _ auth.Principal) (settingsservice.GetResp, error) {
	return settingsservice.GetResp{Item: &s.row}, nil
}

func (s *stubSettingsWrites) SetNameAuthenticated(
	_ context.Context,
	_ auth.Principal,
	raw string,
) (settingsservice.SetNameResp, error) {
	s.row.Name = raw

	return settingsservice.SetNameResp{Item: s.row}, nil
}

func (s *stubSettingsWrites) SetMaxAccountsAuthenticated(
	_ context.Context,
	_ auth.Principal,
	maxAccounts int,
) (settingsservice.SetMaxAccountsResp, error) {
	s.writtenMax = maxAccounts
	s.maxWrites++
	s.row.MaxAccounts = int64(maxAccounts)

	return settingsservice.SetMaxAccountsResp{Item: s.row}, nil
}

// TestHandler_GetSettings pins the read's primary path: the stored row comes
// back as the response's item, name included.
func TestHandler_GetSettings(t *testing.T) {
	t.Parallel()

	service := &stubSettingsWrites{row: paritySettings()}
	handler := handlers.NewHandler(handlers.Dependencies{Settings: service})

	answer, err := handler.GetSettings(t.Context(), oas.GetSettingsParams{})
	require.NoError(t, err)

	got, ok := answer.(*oas.SettingsResponse)
	require.True(t, ok, "unexpected response %T", answer)
	require.Equal(t, "signer-01", got.Item.Name.Value)
	require.Equal(t, int64(9), got.Item.MaxAccounts)
}

// TestHandler_UpdateSettings pins the write's primary path over the one field
// this test sends: the parsed int64 reaches the service as the domain's int,
// and the row re-read after the write is the response's item. The partial
// update's other field and the refusal ladders are the settings.go mappings
// the root package exercises over HTTP.
func TestHandler_UpdateSettings(t *testing.T) {
	t.Parallel()

	service := &stubSettingsWrites{row: paritySettings()}
	handler := handlers.NewHandler(handlers.Dependencies{Settings: service})

	answer, err := handler.UpdateSettings(t.Context(), &oas.UpdateSettingsRequest{
		MaxAccounts: oas.NewOptInt64(12),
	}, oas.UpdateSettingsParams{})
	require.NoError(t, err)

	got, ok := answer.(*oas.SettingsResponse)
	require.True(t, ok, "unexpected response %T", answer)
	require.Equal(t, 12, service.writtenMax,
		"the body's int64 must reach the service as the domain's int")
	require.Equal(t, 1, service.maxWrites)
	require.Equal(t, int64(12), got.Item.MaxAccounts)
	require.Equal(t, "signer-01", got.Item.Name.Value,
		"the fields the body did not send keep their stored values")
}
