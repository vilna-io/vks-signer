package pairing

import (
	"bytes"
	"time"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// HubPairing is the signer's single trusted Hub binding.
type HubPairing struct {
	HubID               ids.HubID
	IdentityPublicKey   []byte
	IdentityFingerprint string
	Endpoint            string
	SessionGeneration   int64
	PairedAt            time.Time
	CreatedAt           time.Time
	UpdatedAt           time.Time
}

// Clone returns an independently owned pairing projection.
func (p *HubPairing) Clone() *HubPairing {
	if p == nil {
		return nil
	}

	result := *p
	result.IdentityPublicKey = bytes.Clone(p.IdentityPublicKey)

	return &result
}
