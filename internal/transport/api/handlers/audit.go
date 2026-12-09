package handlers

import (
	"context"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/app/auditservice"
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

	resp, err := h.auditEvents.ListAndCount(ctx, decode.Principal(ctx), auditservice.ListDTO{
		Pagination: auditservice.Pagination{
			SortBy: query.SortBy, Limit: query.Limit, Page: query.Page,
		},
	})
	if err != nil {
		return nil, werr.Wrapf(err, "reading the audit-event page")
	}

	return &oas.ListAuditEventsResponse{
		Items: encode.ToAuditEvents(resp.Items),
		Pager: encode.ToPager(resp.Pager, resp.Total),
	}, nil
}
