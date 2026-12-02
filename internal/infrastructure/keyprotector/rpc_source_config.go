package keyprotector

import (
	"context"
	"encoding/json"

	"github.com/vilna-io/vks-signer/internal/domain/rpcsource"
)

// rpcSourceConfig is the persisted plaintext format inside version-1 ciphertext.
// Serialization belongs to this boundary, not the domain or application services.
type rpcSourceConfig struct {
	Endpoint string            `json:"endpoint"`
	Headers  map[string]string `json:"headers"`
}

func (p *rpcSourceProtector) SealRPCSource(
	ctx context.Context,
	binding rpcsource.Binding,
	config rpcsource.Config,
) ([]byte, error) {
	owned := config.Clone()
	plaintext, err := json.Marshal(rpcSourceConfig{Endpoint: owned.Endpoint, Headers: owned.Headers})
	if err != nil {
		return nil, errRPCSourceCustody
	}
	defer clear(plaintext)

	return p.sealConfigBytes(ctx, binding, plaintext)
}

func (p *rpcSourceProtector) OpenRPCSource(
	ctx context.Context,
	binding rpcsource.Binding,
	ciphertext []byte,
) (rpcsource.Config, error) {
	plaintext, err := p.openConfigBytes(ctx, binding, ciphertext)
	if err != nil {
		return rpcsource.Config{}, errRPCSourceCustody
	}
	defer plaintext.Zero()
	var stored rpcSourceConfig
	err = json.Unmarshal(plaintext.Bytes(), &stored)
	if err != nil {
		return rpcsource.Config{}, errRPCSourceCustody
	}
	// JSON decoding allocates this operation's own map; no retained state aliases it.
	return rpcsource.Config{Endpoint: stored.Endpoint, Headers: stored.Headers}, nil
}
