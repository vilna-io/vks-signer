package keyprotector

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"sync"

	"github.com/gokern/werr/v2"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/rpcsource"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
)

const rpcSourcePurpose = "vks-signer/rpc-source/v1"

var errRPCSourceCustody = errors.New("RPC source custody unavailable")

// custodyFailure is the custody class together with the error the crypto
// primitive returned (a key size, a failed authentication, an entropy failure):
// those texts name no key or plaintext byte, so the reason stays in the chain.
func custodyFailure(cause error) error { return werr.Wrap(errors.Join(errRPCSourceCustody, cause)) }

type RPCSourceProtector struct {
	mu       sync.Mutex
	key      *secret.Buf
	signerID ids.SignerID
}

func (p *Protector) deriveRPCSource(signerID ids.SignerID) (*RPCSourceProtector, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.usableMaster() != nil {
		return nil, werr.Wrap(errRPCSourceCustody)
	}
	key := secret.NewBuf(chacha20poly1305.KeySize)
	_, err := io.ReadFull(hkdf.New(sha256.New, p.master.Bytes(), nil, []byte(rpcSourcePurpose)), key.Bytes())
	if err != nil {
		key.Zero()

		return nil, custodyFailure(err)
	}

	return &RPCSourceProtector{mu: sync.Mutex{}, key: key, signerID: signerID}, nil
}
func rpcSourceAAD(b rpcsource.Binding) []byte {
	var out []byte
	for _, field := range []string{rpcSourcePurpose, b.SignerID.String(), b.ChainGID, b.SourceID.String(), "1"} {
		out = binary.BigEndian.AppendUint32(out, uint32(len(field)))
		out = append(out, field...)
	}

	return out
}
func (p *RPCSourceProtector) valid(ctx context.Context, b rpcsource.Binding) bool {
	return b.SignerID == p.signerID && p.key != nil && !b.SourceID.IsZero() &&
		ctx.Err() == nil && rpcsource.ValidChain(b.ChainGID)
}
func (p *RPCSourceProtector) sealConfigBytes(ctx context.Context, b rpcsource.Binding, plain []byte) ([]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.valid(ctx, b) {
		return nil, werr.Wrap(errRPCSourceCustody)
	}
	cipher, err := chacha20poly1305.NewX(p.key.Bytes())
	if err != nil {
		return nil, custodyFailure(err)
	}
	sealed := make([]byte, 1+chacha20poly1305.NonceSizeX)
	sealed[0] = 1
	_, err = rand.Read(sealed[1:])
	if err != nil {
		return nil, custodyFailure(err)
	}

	return cipher.Seal(sealed, sealed[1:], plain, rpcSourceAAD(b)), nil
}

func (p *RPCSourceProtector) openConfigBytes(
	ctx context.Context,
	b rpcsource.Binding,
	sealed []byte,
) (*secret.Buf, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	const prefix = 1 + chacha20poly1305.NonceSizeX
	if len(sealed) < prefix+chacha20poly1305.Overhead || !p.valid(ctx, b) {
		return nil, werr.Wrap(errRPCSourceCustody)
	}
	if sealed[0] != 1 {
		return nil, werr.Wrap(errRPCSourceCustody)
	}
	cipher, err := chacha20poly1305.NewX(p.key.Bytes())
	if err != nil {
		return nil, custodyFailure(err)
	}
	plain, err := cipher.Open(nil, sealed[1:prefix], sealed[prefix:], rpcSourceAAD(b))
	if err != nil {
		return nil, custodyFailure(err)
	}

	return secret.WrapBuf(plain), nil
}
func (p *RPCSourceProtector) close() {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.key != nil {
		p.key.Zero()
		p.key = nil
	}
}
func (c *APICustodian) RPCSourceProtector() *RPCSourceProtector { return c.rpcSource }
