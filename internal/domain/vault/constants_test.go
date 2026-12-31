package vault_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/vault"
)

// The byte bounds a relay frame is held to must never refuse a genuine
// version: the largest one the core accepts -- every participant the access
// rule allows, the deepest sequence, seats as a created version names them
// -- and a decision on it fit with room to spare.
func TestTheLargestGenuineVersionFitsTheFrameBounds(t *testing.T) {
	t.Parallel()

	who := newCast(t)
	holders := []string{holderA, holderB, holderC, fourthHolder, fifthHolder}
	require.Len(t, holders, accessrule.MaxParticipants)

	root := who.first(t, threshold(2, holders...), holders...)
	largest := next(root, nil)
	largest.Sequence = vault.MaxSequence

	for i := range largest.Participants {
		require.True(t, strings.HasPrefix(largest.Participants[i].Seat, artifacts.SeatPrefix),
			"the fixture's seats must be the form a created version names")
	}

	require.NoError(t, largest.Validate(), "the fixture must stay well-formed for the core")

	manifest := largest.Canonical()
	require.LessOrEqual(t, 2*len(manifest), vault.MaxManifestCanonicalBytes,
		"the manifest bound leaves less than twice the largest genuine manifest")

	entry := who.entry(t, largest)
	for _, decision := range entry.Acceptances {
		require.LessOrEqual(t, 4*len(decision.Acceptance.Canonical()), vault.MaxDecisionCanonicalBytes,
			"the decision bound leaves less than four times the largest genuine decision")
	}

	require.Equal(t, artifacts.MaxLineageLength, int(vault.MaxSequence)+1)
}
