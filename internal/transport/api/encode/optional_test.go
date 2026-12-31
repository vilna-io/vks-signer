package encode_test

import (
	"encoding/json"
	"testing"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/transport/api/encode"
	"github.com/vilna-io/vks-signer/internal/view"
)

// An optional view field is present on the wire exactly when it holds a value:
// absence is a missing key, never a null and never an empty string.
func TestOptionalAccountFieldsAppearOnlyWhenSet(t *testing.T) {
	t.Parallel()

	absent := marshal(t, encode.ToAccount(view.AccountView{}))

	var keys map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(absent, &keys))
	for _, key := range []string{"address", "certificate_hash", "failure_code"} {
		require.NotContains(t, keys, key)
	}

	present := marshal(t, encode.ToAccount(view.AccountView{
		Address:         null.From("tb1qaddress"),
		CertificateHash: null.From("sha256:" + "ab"),
		FailureCode:     null.From(""),
	}))

	keys = nil
	require.NoError(t, json.Unmarshal(present, &keys))
	require.JSONEq(t, `"tb1qaddress"`, string(keys["address"]))
	require.JSONEq(t, `"sha256:ab"`, string(keys["certificate_hash"]))
	require.Contains(t, keys, "failure_code", "a set empty value is still present")
}

func TestOptionalAuditSubjectsAppearOnlyWhenSet(t *testing.T) {
	t.Parallel()

	vaultID := uuid.MustParse("01993c3c-0000-7000-8000-000000000001")

	system := view.AuditActorView{Kind: "system"}

	absentEvent, err := encode.ToAuditEvent(view.AuditEventView{Actor: system})
	require.NoError(t, err)

	absent := marshal(t, absentEvent)

	var keys map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(absent, &keys))
	require.NotContains(t, keys, "vault_id")
	require.NotContains(t, keys, "account_id")

	presentEvent, err := encode.ToAuditEvent(view.AuditEventView{Actor: system, VaultID: null.From(vaultID)})
	require.NoError(t, err)

	present := marshal(t, presentEvent)

	keys = nil
	require.NoError(t, json.Unmarshal(present, &keys))
	require.JSONEq(t, `"`+vaultID.String()+`"`, string(keys["vault_id"]))
	require.NotContains(t, keys, "account_id")
}

// marshal encodes a contract value the way the server does: through the
// pointer-receiver encoder of the generated type.
func marshal[T any](t *testing.T, value T) []byte {
	t.Helper()

	data, err := json.Marshal(&value)
	require.NoError(t, err)

	return data
}
