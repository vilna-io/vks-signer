package encode

import (
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/domain/rpcsource"
)

// ToRPCSource renders one RPC source's public metadata: which chain it serves
// and its id, never its endpoint or headers.
func ToRPCSource(metadata rpcsource.Metadata) oas.RPCSource {
	return oas.RPCSource{ChainGid: metadata.ChainGID, SourceID: metadata.SourceID.UUID()}
}

// ToRPCSourceList renders the configured sources.
func ToRPCSourceList(items []rpcsource.Metadata) *oas.ListRPCSourcesResponse {
	out := make([]oas.RPCSource, len(items))
	for i, item := range items {
		out[i] = ToRPCSource(item)
	}

	return &oas.ListRPCSourcesResponse{Items: out}
}

// ToRPCSourceResponse renders the source a replacement stored.
func ToRPCSourceResponse(metadata rpcsource.Metadata) *oas.RPCSource {
	out := ToRPCSource(metadata)

	return &out
}
