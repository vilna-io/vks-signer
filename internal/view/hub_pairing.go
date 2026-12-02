package view

import (
	"bytes"
	"time"

	"github.com/google/uuid"

	"github.com/vilna-io/vks-signer/internal/domain/pairing"
)

// HubPairing is the committed singleton as a manager sees it. Every field is
// public: a Hub identity key is a public key, and the endpoint is where this
// signer's runtime dials.
type HubPairing struct {
	HubID               uuid.UUID
	IdentityPublicKey   []byte
	IdentityFingerprint string
	Endpoint            string
	PairedAt            time.Time
}

// NewHubPairing projects the committed pairing. An absent one projects to the
// zero value rather than panicking: absence is a state this API reports, and a
// caller that reached here with nil has a bug worth seeing as an empty
// projection rather than as a 500 with a stack behind it.
func NewHubPairing(value *pairing.HubPairing) HubPairing {
	if value == nil {
		//nolint:exhaustruct_v5 // an absent pairing projects to the zero value, which is the point.
		return HubPairing{}
	}

	return HubPairing{
		HubID:               value.HubID.UUID(),
		IdentityPublicKey:   bytes.Clone(value.IdentityPublicKey),
		IdentityFingerprint: value.IdentityFingerprint,
		Endpoint:            value.Endpoint,
		PairedAt:            value.PairedAt,
	}
}

// PendingHubPairing is the in-memory enrollment attempt as a manager sees it,
// which is what the manager compares before confirming. The enrollment token
// is absent by construction: this value reaches a browser, and the token
// never does.
type PendingHubPairing struct {
	HubID               uuid.UUID
	IdentityPublicKey   []byte
	IdentityFingerprint string
	Challenge           []byte
	Endpoint            string
	ExpiresAt           time.Time
}

// NewPendingHubPairing projects the pending enrollment attempt, on the same
// terms as its committed sibling above.
func NewPendingHubPairing(value *pairing.PendingEnrollment) PendingHubPairing {
	if value == nil {
		//nolint:exhaustruct_v5 // an absent attempt projects to the zero value, which is the point.
		return PendingHubPairing{}
	}

	return PendingHubPairing{
		HubID:               value.HubID.UUID(),
		IdentityPublicKey:   bytes.Clone(value.IdentityPublicKey),
		IdentityFingerprint: value.IdentityFingerprint,
		Challenge:           bytes.Clone(value.Challenge),
		Endpoint:            value.Endpoint,
		ExpiresAt:           value.ExpiresAt,
	}
}
