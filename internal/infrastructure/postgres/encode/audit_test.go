package encode_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/encode"
)

// An audit event is stored with the actor it names, a person or the system.
// An event without a kind, or with one the node does not declare, is a fault
// of the caller and is refused as an unclassified failure before any row is
// written.
func TestAnAuditEventIsStoredOnlyWithItsActor(t *testing.T) {
	t.Parallel()

	params, err := (&encode.Encoder{}).AuditInsert(&audit.Event{ActorKind: audit.ActorKindSystem})
	require.NoError(t, err)
	require.Equal(t, "system", params.ActorKind)

	for _, kind := range []audit.ActorKind{"", "robot"} {
		_, err = (&encode.Encoder{}).AuditInsert(&audit.Event{ActorKind: kind})
		require.ErrorIs(t, err, errorz.BackendFailure, "kind %q", kind)
	}
}
