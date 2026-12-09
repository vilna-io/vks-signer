package decode

import (
	"maps"

	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/app/rpcsourceservice"
	"github.com/vilna-io/vks-signer/internal/domain/rpcsource"
)

// ToReplaceRPCSource reads the replacement of one chain's source: headers are
// copied so the request's own map is never shared past the boundary.
func ToReplaceRPCSource(
	req *oas.ReplaceRPCSourceRequest,
	params oas.ReplaceRPCSourceParams,
) rpcsourceservice.ReplaceDTO {
	headers := map[string]string{}
	if req.Headers.Set {
		maps.Copy(headers, req.Headers.Value)
	}

	return rpcsourceservice.ReplaceDTO{
		ChainGID: params.ChainGid,
		Config:   rpcsource.Config{Endpoint: req.Endpoint.String(), Headers: headers},
	}
}
