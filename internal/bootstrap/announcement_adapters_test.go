package bootstrap_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/app/accountservice"
	"github.com/vilna-io/vks-signer/internal/workers/announcementresponder"
)

// The closure adapter converts one outcome type into the other by value, so
// the two enumerations must keep the same numbers.
func TestClosureOutcomesKeepTheirNumbersAcrossTheAdapter(t *testing.T) {
	t.Parallel()

	require.EqualValues(t, accountservice.ClosureRetired, announcementresponder.ClosureRetired)
	require.EqualValues(t, accountservice.ClosureAlreadyTerminal, announcementresponder.ClosureAlreadyTerminal)
	require.EqualValues(t, accountservice.ClosureUnknown, announcementresponder.ClosureUnknown)
}
