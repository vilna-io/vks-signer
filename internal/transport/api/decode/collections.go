package decode

import (
	"github.com/vilna-io/vks-openapi/signer/oas"

	vaultservice "github.com/vilna-io/vks-signer/internal/app/vault_service"
	"github.com/vilna-io/vks-signer/pkg/gokit/paging"
)

const (
	sortReceivedAt     paging.SortField = "received_at"
	sortReceivedAtDesc paging.SortField = "-received_at"
	sortState          paging.SortField = "state"
	sortStateDesc      paging.SortField = "-state"
	sortInvalid        paging.SortField = "invalid"
)

// ToVaultListDTO reads the filtered vault page request.
func ToVaultListDTO(params oas.ListVaultsParams) vaultservice.ListDTO {
	var states []string
	if len(params.State) > 0 {
		states = make([]string, len(params.State))
		for index, state := range params.State {
			states[index] = string(state)
		}
	}

	return vaultservice.ListDTO{
		Filter: vaultservice.Filter{
			States: states,
		},
		Pagination: vaultservice.Pagination{
			SortBy: vaultSort(params.Sort.Or("")),
			Limit:  int(params.Limit.Or(0)),
			Page:   int(params.Page.Or(0)),
		},
	}
}

// ToInvitationListDTO fixes the invitation projection to invited vaults.
func ToInvitationListDTO(params oas.ListInvitationsParams) vaultservice.ListDTO {
	return vaultservice.ListDTO{
		Filter: vaultservice.Filter{States: []string{"invited"}},
		Pagination: vaultservice.Pagination{
			SortBy: invitationSort(params.Sort.Or("")),
			Limit:  int(params.Limit.Or(0)),
			Page:   int(params.Page.Or(0)),
		},
	}
}

func transactionSort(value oas.TransactionSort) paging.SortField {
	switch value {
	case "":
		return ""
	case oas.TransactionSortReceivedAt:
		return sortReceivedAt
	case oas.TransactionSortMinusReceivedAt:
		return sortReceivedAtDesc
	case oas.TransactionSortExpiresAt:
		return "expires_at"
	case oas.TransactionSortMinusExpiresAt:
		return "-expires_at"
	case oas.TransactionSortState:
		return sortState
	case oas.TransactionSortMinusState:
		return sortStateDesc
	default:
		return sortInvalid
	}
}

func vaultSort(value oas.VaultSort) paging.SortField {
	switch value {
	case "":
		return ""
	case oas.VaultSortReceivedAt:
		return sortReceivedAt
	case oas.VaultSortMinusReceivedAt:
		return sortReceivedAtDesc
	case oas.VaultSortState:
		return sortState
	case oas.VaultSortMinusState:
		return sortStateDesc
	default:
		return sortInvalid
	}
}

func invitationSort(value oas.InvitationSort) paging.SortField {
	switch value {
	case "":
		return ""
	case oas.InvitationSortReceivedAt:
		return sortReceivedAt
	case oas.InvitationSortMinusReceivedAt:
		return sortReceivedAtDesc
	case oas.InvitationSortExpiresAt:
		return "expires_at"
	case oas.InvitationSortMinusExpiresAt:
		return "-expires_at"
	case oas.InvitationSortState:
		return sortState
	case oas.InvitationSortMinusState:
		return sortStateDesc
	default:
		return sortInvalid
	}
}
