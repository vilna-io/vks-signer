package ids_test

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/errorz"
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
	require.Equal(t, raw, ids.SignerIDFromUUID(raw).UUID())
	require.Equal(t, raw, ids.HubIDFromUUID(raw).UUID())
	require.Equal(t, raw, ids.VaultIDFromUUID(raw).UUID())
	require.Equal(t, raw, ids.AccountIDFromUUID(raw).UUID())
	require.Equal(t, raw, ids.AttemptIDFromUUID(raw).UUID())
	require.Equal(t, raw, ids.IntentIDFromUUID(raw).UUID())
	require.Equal(t, raw, ids.EventIDFromUUID(raw).UUID())
	require.Equal(t, raw, ids.MessageIDFromUUID(raw).UUID())
	require.Equal(t, raw, ids.UserIDFromUUID(raw).UUID())
	require.Equal(t, raw, ids.SessionIDFromUUID(raw).UUID())
	require.Equal(t, raw, ids.GenerationIDFromUUID(raw).UUID())
}

func TestSignerIDOwnsTextSerialization(t *testing.T) {
	t.Parallel()

	const encoded = "01993c3c-0000-7000-8000-000000000101"
	signerID, err := ids.ParseSignerID(encoded)
	require.NoError(t, err)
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

	err = decoded.UnmarshalText([]byte("not-a-uuid"))
	require.Error(t, err)
	require.ErrorIs(t, err, errorz.RequestInvalid,
		"the refusal must carry the registry's classification")
}
