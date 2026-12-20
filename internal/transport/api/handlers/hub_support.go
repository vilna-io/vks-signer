package handlers

import (
	"context"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/transport/api/decode"
	"github.com/vilna-io/vks-signer/internal/transport/api/encode"
)

// GetHubSupport reports what this signer announced to the paired Hub, the
// Hub's last answer and the latest verified support policy, as the worker
// recorded them. The application decides what is known; this handler only
// spells it.
func (h *Handler) GetHubSupport(ctx context.Context,
	_ oas.GetHubSupportParams,
) (oas.GetHubSupportRes, error) {
	found, err := h.hubSupport.Get(ctx, decode.Principal(ctx))
	if err != nil {
		return nil, werr.Wrapf(err, "reading the Hub support")
	}

	return encode.ToHubSupportResponse(found), nil
}
