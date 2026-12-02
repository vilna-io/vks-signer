package ids_test

import (
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// wantVersion pins UUIDv7, whose timestamp ordering is used for stored audit
// events. Random UUIDs would not preserve that ordering property.
const wantVersion = uuid.Version(7)

// TestEveryOwnedConstructorProducesAUUIDv7 goes through the exported surface,
// one case per signer-owned identifier. The Hub and vks-core artifacts own
// VaultID, AccountID, AttemptID and IntentID, so those types deliberately
// have no constructors here.
func TestEveryOwnedConstructorProducesAUUIDv7(t *testing.T) {
	t.Parallel()

	assertUUIDv7(t, "NewSignerID", ids.NewSignerID)
	assertUUIDv7(t, "NewEventID", ids.NewEventID)
	assertUUIDv7(t, "NewMessageID", ids.NewMessageID)
	assertUUIDv7(t, "NewUserID", ids.NewUserID)
	assertUUIDv7(t, "NewSessionID", ids.NewSessionID)
	assertUUIDv7(t, "NewGenerationID", ids.NewGenerationID)
}

func assertUUIDv7[T interface{ UUID() uuid.UUID }](t *testing.T, name string, newID func() (T, error)) {
	t.Helper()

	id, err := newID()
	if err != nil {
		require.FailNow(t, "assertion failed", "%s: %v", name, err)
	}

	raw := id.UUID()
	require.Equal(t, wantVersion, raw.Version(), "%s produced the wrong UUID version", name)
	require.Equal(t, uuid.RFC4122, raw.Variant(), "%s produced the wrong UUID variant", name)
	require.NotEqual(t, uuid.Nil, raw, "%s produced the nil UUID", name)
}

// TestIdentifiersSortInGenerationOrder is the property the version number is a
// proxy for. A version check alone would still pass if a future v7
// implementation shuffled its timestamp bytes, and it is the ORDER that task
// 10's audit chain reads, not the version nibble.
func TestIdentifiersSortInGenerationOrder(t *testing.T) {
	t.Parallel()

	const count = 64

	previous, err := ids.NewEventID()
	if err != nil {
		require.FailNow(t, "assertion failed", "NewEventID: %v", err)
	}

	for i := range count {
		next, nextErr := ids.NewEventID()
		if nextErr != nil {
			require.FailNow(t, "assertion failed", "NewEventID: %v", nextErr)
		}

		// String order and byte order agree for a UUID, and the string is what
		// an ORDER BY on a uuid column compares in effect.
		if next.String() <= previous.String() {
			require.FailNow(
				t,
				"assertion failed",
				"id %d (%s) does not sort after its predecessor (%s)",
				i,
				next,
				previous,
			)
		}

		previous = next
	}
}
