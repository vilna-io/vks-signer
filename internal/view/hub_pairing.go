package view

import (
	"bytes"
	"time"

	"github.com/google/uuid"

	"github.com/vilna-io/vks-signer/internal/domain/pairing"
)

// HubPairingView is the committed singleton as a manager sees it. Every field is
// public: a Hub identity key is a public key, and the endpoint is where this
// signer's runtime dials.
type HubPairingView struct {
	HubID               uuid.UUID
	IdentityPublicKey   []byte
	IdentityFingerprint string
	Endpoint            string
	PairedAt            time.Time
}

// ToHubPairingView projects the committed pairing. An absent one projects to the
// zero value rather than panicking: absence is a state this API reports, and a
// caller that reached here with nil has a bug worth seeing as an empty
// projection rather than as a 500 with a stack behind it.
func ToHubPairingView(value *pairing.HubPairing) HubPairingView {
	if value == nil {
		//nolint:exhaustruct_v5 // an absent pairing projects to the zero value, which is the point.
		return HubPairingView{}
	}

	return HubPairingView{
		HubID:               value.HubID.UUID(),
		IdentityPublicKey:   bytes.Clone(value.IdentityPublicKey),
		IdentityFingerprint: value.IdentityFingerprint,
		Endpoint:            value.Endpoint,
		PairedAt:            value.PairedAt,
	}
}

// PendingHubPairingView is the in-memory enrollment attempt as a manager sees it,
// which is what the manager compares before confirming. The enrollment token
// is absent by construction: this value reaches a browser, and the token
// never does.
type PendingHubPairingView struct {
	HubID               uuid.UUID
	IdentityPublicKey   []byte
	IdentityFingerprint string
	Challenge           []byte
	Endpoint            string
	ExpiresAt           time.Time
}

// ToPendingHubPairingView projects the pending enrollment attempt, on the same
// terms as its committed sibling above.
func ToPendingHubPairingView(value *pairing.PendingEnrollment) PendingHubPairingView {
	if value == nil {
		//nolint:exhaustruct_v5 // an absent attempt projects to the zero value, which is the point.
		return PendingHubPairingView{}
	}

	return PendingHubPairingView{
		HubID:               value.HubID.UUID(),
		IdentityPublicKey:   bytes.Clone(value.IdentityPublicKey),
		IdentityFingerprint: value.IdentityFingerprint,
		Challenge:           bytes.Clone(value.Challenge),
		Endpoint:            value.Endpoint,
		ExpiresAt:           value.ExpiresAt,
	}
}
