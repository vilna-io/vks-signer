package ids_test

import (
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// TestPartyNameMatchesCoreDerivation closes the seam vks-core leaves open:
// vks-core DERIVES a party name from the signer id and keeps its prefix
// unexported, while this repository spells its own copy. Nothing but a test
// ties the two, and a drift would surface as two names for one participant —
// with no log line naming the prefix.
func TestPartyNameMatchesCoreDerivation(t *testing.T) {
	t.Parallel()

	roster := []ids.SignerID{
		ids.SignerIDFromUUID(uuid.Must(uuid.NewV7())),
		ids.SignerIDFromUUID(uuid.Must(uuid.NewV7())),
		ids.SignerIDFromUUID(uuid.Must(uuid.NewV7())),
	}

	for _, id := range roster {
		require.Equal(t, artifacts.PartyName(id.UUID()), ids.PartyName(id),
			"this repository and vks-core derive different party names for signer %s", id)
		require.Equal(t, ids.PartyNamePrefix+id.String(), ids.PartyName(id),
			"the party name is not the documented URN form")
	}
}

// Party names must contain globally unique signer identities in the required
// URN form. Vault-local role labels collide across vaults; bare identifiers
// omit the protocol's name format.
func TestPartyNamesAreGloballyUniqueAcrossVaults(t *testing.T) {
	t.Parallel()

	first := []ids.SignerID{
		ids.SignerIDFromUUID(uuid.Must(uuid.NewV7())),
		ids.SignerIDFromUUID(uuid.Must(uuid.NewV7())),
	}
	second := []ids.SignerID{
		ids.SignerIDFromUUID(uuid.Must(uuid.NewV7())),
		ids.SignerIDFromUUID(uuid.Must(uuid.NewV7())),
	}

	seen := make(map[string]ids.SignerID, len(first)+len(second))

	for _, roster := range [][]ids.SignerID{first, second} {
		for _, id := range roster {
			name := ids.PartyName(id)

			owner, collision := seen[name]
			if collision {
				require.FailNow(t, "assertion failed", "signers %s and %s share the party name %q",
					owner, id, name)
			}

			seen[name] = id
		}
	}

	require.Len(t, seen, len(first)+len(second),
		"two vaults of %d and %d signers produced %d distinct party names",
		len(first), len(second), len(seen))
}
