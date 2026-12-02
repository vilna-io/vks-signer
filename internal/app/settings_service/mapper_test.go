package settings_service_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	settingsservice "github.com/vilna-io/vks-signer/internal/app/settings_service"
	domainsettings "github.com/vilna-io/vks-signer/internal/domain/settings"
)

// One row projects once: the manager's half and the Hub's answer travel in the
// same projection, because the status endpoint reads the second while the
// settings resource reads the first.
func TestToOneRespProjectsBothHalvesOfTheRow(t *testing.T) {
	t.Parallel()

	updated := time.Date(2026, time.September, 10, 12, 0, 0, 0, time.UTC)

	resp := settingsservice.NewRespMapper().ToOneResp(&domainsettings.Settings{
		Name:          "signer-01",
		HubName:       "signer-02",
		HubNameStatus: domainsettings.HubNameStatusConflict,
		MaxAccounts:   7,
		UpdatedAt:     updated,
	})

	require.Equal(t, "signer-01", resp.Item.Name)
	require.Equal(t, "signer-02", resp.Item.HubName)
	require.Equal(t, "conflict", resp.Item.HubNameStatus)
	require.Equal(t, int64(7), resp.Item.MaxAccounts)
	require.Equal(t, updated, resp.Item.UpdatedAt)
}

// The never-written row crosses as a nil Item rather than a zero projection: a
// settings resource that exists and says nothing is the one answer this row
// cannot produce.
func TestToGetRespCarriesTheNeverWrittenRowAsANilItem(t *testing.T) {
	t.Parallel()

	require.Nil(t, settingsservice.NewRespMapper().ToGetResp(nil).Item)

	found := settingsservice.NewRespMapper().ToGetResp(&domainsettings.Settings{Name: "signer-01"})
	require.NotNil(t, found.Item)
	require.Equal(t, "signer-01", found.Item.Name)
}
