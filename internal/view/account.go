package view

import (
	"bytes"
	"time"

	"github.com/gokern/null"
	"github.com/google/uuid"

	"github.com/vilna-io/vks-signer/internal/domain/account"
)

// AccountView is one account of an accepted vault as a manager sees it — the
// public shadow of its key material: format, family, suite, epoch, address,
// certificate. The signer carries no network parameters of its own; the
// account manifest is storage and the projection never reopens it.
type AccountView struct {
	AccountID       uuid.UUID
	VaultID         uuid.UUID
	AddressFormat   string
	ChainFamily     string
	Suite           string
	KeyEpoch        int64
	State           string
	PublicKey       []byte
	Address         null.Null[string]
	CertificateHash null.Null[string]
	FailureCode     null.Null[string]
	CreatedAt       time.Time
	UpdatedAt       time.Time
}

// ToAccountView projects a stored account. The provisioning axes stay absent
// until provisioning fills them, and the converged public key is public by
// definition — no share, no sealed material and no ciphertext is here.
func ToAccountView(value *account.Account) AccountView {
	return AccountView{
		AccountID:       value.AccountID.UUID(),
		VaultID:         value.VaultID.UUID(),
		AddressFormat:   string(value.AddressFormat),
		ChainFamily:     string(value.Family),
		Suite:           string(value.Suite),
		KeyEpoch:        value.KeyEpoch,
		State:           string(value.State),
		PublicKey:       bytes.Clone(value.PublicKey),
		Address:         value.Address,
		CertificateHash: value.ActiveCertificateHash,
		FailureCode:     value.FailureCode,
		CreatedAt:       value.CreatedAt,
		UpdatedAt:       value.UpdatedAt,
	}
}

// ToAccountViews projects a page of accounts in storage order.
func ToAccountViews(values []*account.Account) []AccountView {
	projections := make([]AccountView, len(values))
	for index, value := range values {
		projections[index] = ToAccountView(value)
	}

	return projections
}
