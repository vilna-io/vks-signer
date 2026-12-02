package settings_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/settings"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

func TestSettingsValidateAcceptsTheDeclaredRange(t *testing.T) {
	t.Parallel()

	for _, maxAccounts := range []int{
		settings.MinMaxAccounts,
		settings.DefaultMaxAccounts,
		settings.MaxMaxAccounts,
	} {
		value := settings.Settings{MaxAccounts: maxAccounts, UpdatedAt: time.UnixMilli(1).UTC()}
		require.NoError(t, value.Validate(), "max_accounts %d", maxAccounts)
	}
}

// TestSettingsValidateRefusesBothSidesAroundTheRange is the caller-facing half
// of settings_max_accounts_check: the refusal arrives as a 400 with a reason,
// not as a 500 from the constraint. A zero is refused rather than defaulted --
// the value arrived from a caller that meant to say something.
func TestSettingsValidateRefusesBothSidesAroundTheRange(t *testing.T) {
	t.Parallel()

	for _, maxAccounts := range []int{0, -1, settings.MaxMaxAccounts + 1} {
		value := settings.Settings{MaxAccounts: maxAccounts, UpdatedAt: time.UnixMilli(1).UTC()}
		err := value.Validate()
		require.ErrorIs(t, err, errorz.SignerSettingsInvalid, "max_accounts %d", maxAccounts)
	}
}

func TestDefaultMaxAccountsIsInsideTheRange(t *testing.T) {
	t.Parallel()

	require.GreaterOrEqual(t, settings.DefaultMaxAccounts, settings.MinMaxAccounts)
	require.LessOrEqual(t, settings.DefaultMaxAccounts, settings.MaxMaxAccounts)
}
