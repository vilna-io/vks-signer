package handlers

import (
	"context"
	"fmt"

	"github.com/vilna-io/vks-openapi/signer/oas"

	auditservice "github.com/vilna-io/vks-signer/internal/app/audit_service"
	"github.com/vilna-io/vks-signer/internal/transport/api/decode"
	"github.com/vilna-io/vks-signer/internal/transport/api/encode"
)

// ListAuditEvents serves the append-only chain. What it publishes is the
// chain's identifiers and hashes: the canonical bytes each event signed, and
// the signature over them, stay in storage.
func (h *Handler) ListAuditEvents(
	ctx context.Context,
	params oas.ListAuditEventsParams,
) (oas.ListAuditEventsRes, error) {
	query := decode.ToPageQuery(params.Limit, params.Page, string(params.Sort.Or("")))

	resp, err := h.auditEvents.ListAndCount(ctx, principal(ctx), auditservice.ListDTO{
		Pagination: auditservice.Pagination{
			SortBy: query.SortBy, Limit: query.Limit, Page: query.Page,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("reading the audit-event page: %w", err)
	}

	return &oas.ListAuditEventsResponse{
		Items: encode.ToAuditEvents(resp.Items),
		Pager: encode.ToPager(resp.Pager),
	}, nil
}
