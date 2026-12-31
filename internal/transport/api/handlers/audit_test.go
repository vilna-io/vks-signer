package handlers_test

// The parity floor for the audit-surface operation:
// one test named TestHandler_<Operation> per contract operation, pinning only
// the operation's primary decode -> one application call -> encode path.

import (
	"context"
	"testing"
	"time"

	"github.com/gokern/paging"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/app/auditservice"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/transport/api/handlers"
	"github.com/vilna-io/vks-signer/internal/view"
)

// stubAuditChain is the append-only chain as the audit parity test sees it:
// one canned page.
type stubAuditChain struct {
	items []view.AuditEventView
	pager paging.PagerParams
}

func (s *stubAuditChain) ListAndCount(
	_ context.Context,
	_ auth.Principal,
	_ auditservice.ListDTO,
) (auditservice.ListAndCountResp, error) {
	return auditservice.ListAndCountResp{Items: s.items, Pager: s.pager, Total: parityTotal}, nil
}

// TestHandler_ListAuditEvents pins the collection's primary path: the page
// the chain answered is the page the response carries, as the chain's
// published identifiers and hashes.
func TestHandler_ListAuditEvents(t *testing.T) {
	t.Parallel()

	service := &stubAuditChain{
		items: []view.AuditEventView{{
			Actor:             view.AuditActorView{Kind: "system"},
			AuditEventID:      uuid.MustParse("01993c3c-0000-7000-8000-000000000901"),
			SignerID:          uuid.MustParse("01993c3c-0000-7000-8000-000000000902"),
			Sequence:          1,
			EventType:         "vault_invited",
			EventPayloadHash:  "sha256:" + hex32(0xa1),
			PreviousEventHash: "",
			CanonicalHash:     "sha256:" + hex32(0xa2),
			CreatedAt:         time.Unix(1_700_000_100, 0).UTC(),
		}},
		pager: parityPager(t),
	}
	handler := handlers.New(handlers.Dependencies{AuditEvents: service})

	answer, err := handler.ListAuditEvents(t.Context(), oas.ListAuditEventsParams{})
	require.NoError(t, err)

	got, ok := answer.(*oas.ListAuditEventsResponse)
	require.True(t, ok, "unexpected response %T", answer)
	require.Len(t, got.Items, 1)
	require.Equal(t, int64(parityTotal), got.Pager.Total)
	require.Equal(t, "vault_invited", got.Items[0].EventType)
}
