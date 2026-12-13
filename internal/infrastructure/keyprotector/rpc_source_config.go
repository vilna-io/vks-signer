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

func (p *RPCSourceProtector) SealRPCSource(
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

func (p *RPCSourceProtector) OpenRPCSource(
	ctx context.Context,
	binding rpcsource.Binding,
	ciphertext []byte,
) (rpcsource.Config, error) {
	plaintext, err := p.openConfigBytes(ctx, binding, ciphertext)
	if err != nil {
		return rpcsource.Config{}, err
	}
	defer plaintext.Zero()
	var stored rpcSourceConfig
	err = json.Unmarshal(plaintext.Bytes(), &stored)
	if err != nil {
		// Kept as a fixed class on purpose (leak path): the plaintext is a customer's
		// RPC endpoint and request headers, and encoding/json quotes the byte it
		// stopped at ("invalid character 'x' ...") and the field it could not
		// assign, so the decoder's error would carry a piece of the decrypted
		// credential into the process log and the tracker.
		// TestOpenRPCSourceDecodeFailureQuotesNoPlaintext fails without it.
		return rpcsource.Config{}, errRPCSourceCustody
	}
	// JSON decoding allocates this operation's own map; no retained state aliases it.
	return rpcsource.Config{Endpoint: stored.Endpoint, Headers: stored.Headers}, nil
}
