package audit_test

import (
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// TestEventTypesAreUniqueAndLowercase pins the two properties the vocabulary
// rests on: no word shadows another (a duplicate would silently widen what a
// reader accepts as a known type), and every word is lowercase like every enum
// in the new canon -- while artifacts.EventType's UPPERCASE words ride only
// inside the signed artifact's canonical bytes.
func TestEventTypesAreUniqueAndLowercase(t *testing.T) {
	t.Parallel()

	declared := audit.EventTypes()
	require.NotEmpty(t, declared)

	seen := make(map[audit.EventType]struct{}, len(declared))
	for _, eventType := range declared {
		_, duplicate := seen[eventType]
		require.False(t, duplicate, "duplicate event type %q", eventType)
		seen[eventType] = struct{}{}

		require.Equal(t, eventType, audit.EventType(strings.ToLower(string(eventType))),
			"event type %q is not lowercase", eventType)
	}
}

func TestCloneIsolatesEveryMutableField(t *testing.T) {
	t.Parallel()

	vaultID := ids.VaultIDFromUUID(uuid.Must(uuid.NewV7()))
	accountID := ids.AccountIDFromUUID(uuid.Must(uuid.NewV7()))
	previous := "sha256:aa"
	signerID, err := ids.NewSignerID()
	require.NoError(t, err)
	eventID, err := ids.NewEventID()
	require.NoError(t, err)

	base := &audit.Event{
		EventID:           eventID,
		SignerID:          signerID,
		VaultID:           &vaultID,
		AccountID:         &accountID,
		Sequence:          4,
		PreviousEventHash: &previous,
		EventType:         string(audit.EventVaultAccepted),
		EventPayloadHash:  "sha256:bb",
		CanonicalBytes:    []byte{0x01},
		CanonicalHash:     "sha256:cc",
		IdentitySignature: []byte{0x02},
		CreatedAt:         time.UnixMilli(1).UTC(),
		UpdatedAt:         time.UnixMilli(1).UTC(),
	}

	clone := base.Clone()
	*clone.PreviousEventHash = "sha256:zz"
	*clone.VaultID = ids.VaultIDFromUUID(uuid.Must(uuid.NewV7()))
	*clone.AccountID = ids.AccountIDFromUUID(uuid.Must(uuid.NewV7()))
	clone.CanonicalBytes[0] = 0xff
	clone.IdentitySignature[0] = 0xff

	require.Equal(t, "sha256:aa", *base.PreviousEventHash)
	require.Equal(t, vaultID, *base.VaultID)
	require.Equal(t, accountID, *base.AccountID)
	require.Equal(t, []byte{0x01}, base.CanonicalBytes)
	require.Equal(t, []byte{0x02}, base.IdentitySignature)

	require.Nil(t, (*audit.Event)(nil).Clone())
}
