package view

import (
	"bytes"
	"time"

	"github.com/google/uuid"

	"github.com/vilna-io/vks-signer/internal/domain/account"
)

// Account is one account of an accepted vault as a manager sees it — the
// public shadow of its key material: format, family, suite, epoch, address,
// certificate. The signer carries no network parameters of its own; the
// account manifest is storage and the projection never reopens it.
type Account struct {
	AccountID       uuid.UUID
	VaultID         uuid.UUID
	AddressFormat   string
	ChainFamily     string
	Suite           string
	KeyEpoch        int64
	State           string
	PublicKey       []byte
	Address         *string
	CertificateHash *string
	FailureCode     *string
	CreatedAt       time.Time
	UpdatedAt       time.Time
}

// NewAccount projects a stored account. The provisioning axes stay absent
// until provisioning fills them, and the converged public key is public by
// definition — no share, no sealed material and no ciphertext is here.
func NewAccount(value *account.Account) Account {
	return Account{
		AccountID:       value.AccountID.UUID(),
		VaultID:         value.VaultID.UUID(),
		AddressFormat:   string(value.AddressFormat),
		ChainFamily:     string(value.Family),
		Suite:           string(value.Suite),
		KeyEpoch:        value.KeyEpoch,
		State:           string(value.State),
		PublicKey:       bytes.Clone(value.PublicKey),
		Address:         clonePtr(value.Address),
		CertificateHash: clonePtr(value.ActiveCertificateHash),
		FailureCode:     clonePtr(value.FailureCode),
		CreatedAt:       value.CreatedAt,
		UpdatedAt:       value.UpdatedAt,
	}
}

func clonePtr[T any](value *T) *T {
	if value == nil {
		return nil
	}

	result := *value

	return &result
}

// NewAccounts projects a page of accounts in storage order.
func NewAccounts(values []*account.Account) []Account {
	projections := make([]Account, len(values))
	for index, value := range values {
		projections[index] = NewAccount(value)
	}

	return projections
}
