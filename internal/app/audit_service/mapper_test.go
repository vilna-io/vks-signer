package audit_service_test

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	auditservice "github.com/vilna-io/vks-signer/internal/app/audit_service"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// The page a caller receives is a projection and an envelope, never the stored
// chain: the canonical bytes an event signed and the signature over them stay
// in storage, and the total the collection reports rides in the envelope
// rather than beside it.
func TestToListAndCountRespProjectsTheChainAndItsEnvelope(t *testing.T) {
	t.Parallel()

	eventID := ids.EventIDFromUUID(uuid.MustParse("01993c3c-0000-7000-8000-000000000101"))

	signerID, err := ids.ParseSignerID("01993c3c-0000-7000-8000-0000000000a1")
	require.NoError(t, err)

	created := time.Date(2026, time.September, 10, 12, 0, 0, 0, time.UTC)

	pager, err := (auditservice.Pagination{}).Build()
	require.NoError(t, err)

	resp := auditservice.NewRespMapper().ToListAndCountResp(
		[]*audit.Event{{
			EventID:           eventID,
			SignerID:          signerID,
			Sequence:          0,
			EventType:         string(audit.EventHubPaired),
			CanonicalBytes:    []byte("canonical"),
			CanonicalHash:     "sha256:head",
			IdentitySignature: []byte("signature"),
			CreatedAt:         created,
			UpdatedAt:         created,
		}},
		pager.ToPagerParams(),
		7,
	)

	require.Len(t, resp.Items, 1)
	require.Equal(t, eventID.UUID(), resp.Items[0].AuditEventID)
	require.Equal(t, "hub_paired", resp.Items[0].EventType)
	require.Equal(t, "sha256:head", resp.Items[0].CanonicalHash)
	require.Empty(t, resp.Items[0].PreviousEventHash, "the chain head has no predecessor")
	require.Equal(t, int64(7), resp.Pager.Total)
	require.Equal(t, int64(1), resp.Pager.TotalPages)
}
