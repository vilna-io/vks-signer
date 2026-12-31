package handlers

import (
	"context"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-openapi/signer/oas"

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
	resp, err := h.auditEvents.ListAndCount(ctx, decode.Principal(ctx), decode.ToAuditListDTO(params))
	if err != nil {
		return nil, werr.Wrapf(err, "reading the audit-event page")
	}

	response, err := encode.ToAuditEventList(resp.Items, resp.Pager, resp.Total)
	if err != nil {
		return nil, werr.Wrapf(err, "rendering the audit-event page")
	}

	return response, nil
}
