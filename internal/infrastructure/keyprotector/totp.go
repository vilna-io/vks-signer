package keyprotector

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"sync"

	"github.com/gokern/werr/v2"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"

	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
)

const totpPurpose = "vks-signer/auth-totp/v1"

// TOTPProtector retains only a domain-separated authentication key. Construct
// the cipher per operation so Close destroys the only retained key buffer.
type TOTPProtector struct {
	mu       sync.Mutex
	key      *secret.Buf
	signerID ids.SignerID
}

func (p *Protector) deriveTOTP(signerID ids.SignerID) (*TOTPProtector, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	err := p.usableMaster()
	if err != nil {
		return nil, werr.Wrapf(err, "TOTP custody")
	}
	key := secret.NewBuf(chacha20poly1305.KeySize)
	_, err = io.ReadFull(
		hkdf.New(sha256.New, p.master.Bytes(), nil, []byte(totpPurpose)),
		key.Bytes(),
	)
	if err != nil {
		key.Zero()

		return nil, werr.Wrapf(err, "TOTP custody")
	}

	return &TOTPProtector{mu: sync.Mutex{}, key: key, signerID: signerID}, nil
}

// Encoding is fixed: five UTF-8 fields, each prefixed by its uint32 big-endian
// byte length. Generation remains unchanged when a draft becomes active.
func totpAAD(binding auth.TOTPBinding) []byte {
	var aad []byte
	fields := []string{
		totpPurpose,
		binding.SignerID.String(),
		binding.UserID.String(),
		binding.GenerationID.String(),
		"1",
	}
	for _, field := range fields {
		aad = binary.BigEndian.AppendUint32(aad, uint32(len(field)))
		aad = append(aad, field...)
	}

	return aad
}

func (p *TOTPProtector) SealTOTP(ctx context.Context, binding auth.TOTPBinding, plaintext []byte) ([]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	err := p.valid(ctx, binding)
	if err != nil {
		return nil, werr.Wrapf(err, "TOTP custody")
	}
	cipher, err := chacha20poly1305.NewX(p.key.Bytes())
	if err != nil {
		return nil, werr.Wrapf(err, "TOTP custody")
	}
	// version | nonce | ciphertext with authentication tag.
	sealed := make([]byte, 1+chacha20poly1305.NonceSizeX)
	sealed[0] = 1
	_, err = rand.Read(sealed[1:])
	if err != nil {
		return nil, werr.Wrapf(err, "TOTP custody")
	}

	return cipher.Seal(sealed, sealed[1:], plaintext, totpAAD(binding)), nil
}

func (p *TOTPProtector) OpenTOTP(ctx context.Context, binding auth.TOTPBinding, sealed []byte) (*secret.Buf, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	err := p.valid(ctx, binding)
	if err != nil {
		return nil, werr.Wrapf(err, "TOTP custody")
	}
	const prefix = 1 + chacha20poly1305.NonceSizeX
	if len(sealed) < prefix+chacha20poly1305.Overhead || sealed[0] != 1 {
		return nil, auth.ErrUnauthorized
	}
	cipher, err := chacha20poly1305.NewX(p.key.Bytes())
	if err != nil {
		return nil, werr.Wrapf(err, "TOTP custody")
	}
	plaintext, err := cipher.Open(nil, sealed[1:prefix], sealed[prefix:], totpAAD(binding))
	if err != nil {
		return nil, auth.ErrUnauthorized
	}

	return secret.WrapBuf(plaintext), nil
}

func (p *TOTPProtector) valid(ctx context.Context, binding auth.TOTPBinding) error {
	err := ctx.Err()
	if err != nil {
		return werr.Wrapf(err, "TOTP custody")
	}
	if p.key == nil {
		return closedError()
	}
	if binding.SignerID != p.signerID || binding.UserID.IsZero() || binding.GenerationID.IsZero() {
		return auth.ErrUnauthorized
	}

	return nil
}

func (p *TOTPProtector) close() {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.key.Zero()
	p.key = nil
}

func (c *APICustodian) TOTPProtector() *TOTPProtector { return c.totp }
