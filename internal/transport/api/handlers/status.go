package handlers

import (
	"context"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/transport/api/decode"
	"github.com/vilna-io/vks-signer/internal/transport/api/encode"
)

// GetStatus reports readiness, identity fingerprints, the signer's own name
// with the Hub's answer about it, and the Hub pairing state. The application
// assembles all of it per request, never from a cache, and stamps the moment
// of assembly; this handler only spells the answer.
func (h *Handler) GetStatus(ctx context.Context,
	_ oas.GetStatusParams,
) (oas.GetStatusRes, error) {
	found, err := h.status.Get(ctx, decode.Principal(ctx))
	if err != nil {
		return nil, werr.Wrapf(err, "reading the status")
	}

	return encode.ToStatusResponse(found), nil
}
