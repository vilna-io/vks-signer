package encode

import (
	"github.com/gokern/paging"
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/view"
)

// ToAccount renders one account as the manager reads it.
func ToAccount(value view.AccountView) oas.Account {
	return oas.Account{
		AccountID:       value.AccountID,
		VaultID:         value.VaultID,
		AddressFormat:   oas.AddressFormat(value.AddressFormat),
		ChainFamily:     oas.ChainFamily(value.ChainFamily),
		Suite:           value.Suite,
		KeyEpoch:        value.KeyEpoch,
		State:           oas.AccountState(value.State),
		PublicKey:       value.PublicKey,
		Address:         optStringNull(value.Address),
		CertificateHash: optHashNull(value.CertificateHash),
		FailureCode:     optStringNull(value.FailureCode),
		// failure_detail is declared by the contract but owned by the key
		// epoch, not the account row — the domain's account carries only the
		// code. The field stays absent here until the account aggregate itself
		// carries a detail; inventing one from the epoch would be a join this
		// projection has no business making.
		FailureDetail: oas.OptString{Value: "", Set: false},
		CreatedAt:     value.CreatedAt,
		UpdatedAt:     value.UpdatedAt,
	}
}

// ToAccounts renders a page of accounts in storage order.
func ToAccounts(values []view.AccountView) []oas.Account {
	items := make([]oas.Account, len(values))
	for index, value := range values {
		items[index] = ToAccount(value)
	}

	return items
}

// ToAccountResponse renders one account.
func ToAccountResponse(value view.AccountView) *oas.AccountResponse {
	return &oas.AccountResponse{Item: ToAccount(value)}
}

// ToAccountList renders one page of accounts with the resolved page it came from.
func ToAccountList(items []view.AccountView, pager paging.PagerParams, total int) *oas.ListAccountsResponse {
	return &oas.ListAccountsResponse{Items: ToAccounts(items), Pager: ToPager(pager, total)}
}
