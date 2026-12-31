package settings_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/settings"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

func TestNewSettingsAcceptsTheDeclaredRange(t *testing.T) {
	t.Parallel()

	for _, maxAccounts := range []int{
		settings.MinMaxAccounts,
		settings.DefaultMaxAccounts,
		settings.MaxMaxAccounts,
	} {
		_, err := settings.NewSettings("", "", settings.HubNameStatusUnknown, maxAccounts, time.UnixMilli(1).UTC())
		require.NoError(t, err, "max_accounts %d", maxAccounts)
	}
}

// TestNewSettingsRefusesBothSidesAroundTheRange is the caller-facing half
// of settings_max_accounts_check: the refusal arrives as a 400 with a reason,
// not as a 500 from the constraint. A zero is refused rather than defaulted --
// the value arrived from a caller that meant to say something.
func TestNewSettingsRefusesBothSidesAroundTheRange(t *testing.T) {
	t.Parallel()

	for _, maxAccounts := range []int{0, -1, settings.MaxMaxAccounts + 1} {
		_, err := settings.NewSettings("", "", settings.HubNameStatusUnknown, maxAccounts, time.UnixMilli(1).UTC())
		require.ErrorIs(t, err, errorz.SignerSettingsInvalid, "max_accounts %d", maxAccounts)
	}
}

func TestDefaultMaxAccountsIsInsideTheRange(t *testing.T) {
	t.Parallel()

	require.GreaterOrEqual(t, settings.DefaultMaxAccounts, settings.MinMaxAccounts)
	require.LessOrEqual(t, settings.DefaultMaxAccounts, settings.MaxMaxAccounts)
}

// A signer may hold up to a million accounts, the contract's bound, and not
// one more.
func TestNewSettingsAcceptsAMillionAccountsAndNoMore(t *testing.T) {
	t.Parallel()

	_, err := settings.NewSettings("", "", settings.HubNameStatusUnknown, 1_000_000, time.UnixMilli(1).UTC())
	require.NoError(t, err)

	_, err = settings.NewSettings("", "", settings.HubNameStatusUnknown, 1_000_001, time.UnixMilli(1).UTC())
	require.ErrorIs(t, err, errorz.SignerSettingsInvalid)
}
