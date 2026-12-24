package ids_test

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

func TestIdentifierTypesAreDistinct(t *testing.T) {
	t.Parallel()

	types := []reflect.Type{
		reflect.TypeFor[ids.SignerID](),
		reflect.TypeFor[ids.HubID](),
		reflect.TypeFor[ids.VaultID](),
		reflect.TypeFor[ids.AccountID](),
		reflect.TypeFor[ids.AttemptID](),
		reflect.TypeFor[ids.IntentID](),
		reflect.TypeFor[ids.EventID](),
		reflect.TypeFor[ids.MessageID](),
		reflect.TypeFor[ids.UserID](),
		reflect.TypeFor[ids.SessionID](),
		reflect.TypeFor[ids.GenerationID](),
		reflect.TypeFor[ids.InvitationID](),
		reflect.TypeFor[ids.RoundID](),
	}

	for left := range types {
		for right := left + 1; right < len(types); right++ {
			require.NotEqual(t, types[left], types[right], "identifier types %d and %d are aliases", left, right)
		}
	}
}

func TestIdentifiersRoundTripAtUUIDBoundaries(t *testing.T) {
	t.Parallel()

	raw := uuid.MustParse("01993c3c-0000-7000-8000-000000000001")
	require.Equal(t, raw, ids.SignerID(raw).UUID())
	require.Equal(t, raw, ids.HubID(raw).UUID())
	require.Equal(t, raw, ids.VaultID(raw).UUID())
	require.Equal(t, raw, ids.AccountID(raw).UUID())
	require.Equal(t, raw, ids.AttemptID(raw).UUID())
	require.Equal(t, raw, ids.IntentID(raw).UUID())
	require.Equal(t, raw, ids.EventID(raw).UUID())
	require.Equal(t, raw, ids.MessageID(raw).UUID())
	require.Equal(t, raw, ids.UserID(raw).UUID())
	require.Equal(t, raw, ids.SessionID(raw).UUID())
	require.Equal(t, raw, ids.GenerationID(raw).UUID())
	require.Equal(t, raw, ids.InvitationID(raw).UUID())
	require.Equal(t, raw, ids.RoundID(raw).UUID())
}

func TestSignerIDOwnsTextSerialization(t *testing.T) {
	t.Parallel()

	const encoded = "01993c3c-0000-7000-8000-000000000101"
	signerID := ids.SignerID(uuid.MustParse(encoded))
	require.Equal(t, encoded, signerID.String())

	text, err := signerID.MarshalText()
	require.NoError(t, err)
	require.Equal(t, encoded, string(text))

	payload, err := json.Marshal(signerID)
	require.NoError(t, err)
	require.JSONEq(t, `"`+encoded+`"`, string(payload))

	var decoded ids.SignerID
	require.NoError(t, decoded.UnmarshalText(text))
	require.Equal(t, signerID, decoded)

	require.Error(t, decoded.UnmarshalText([]byte("not-a-uuid")))
	require.Equal(t, signerID, decoded, "a refused text leaves the value as it was")
}
