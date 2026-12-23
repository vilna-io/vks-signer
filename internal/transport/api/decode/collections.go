package decode

import (
	"github.com/gokern/paging"
	"github.com/google/uuid"
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/app/accountservice"
	"github.com/vilna-io/vks-signer/internal/app/auditservice"
	"github.com/vilna-io/vks-signer/internal/app/vaultservice"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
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

// ToInvitationListDTO reads the invitation page request: the shown states to
// filter by, the page and the sort.
func ToInvitationListDTO(params oas.ListInvitationsParams) vaultservice.ListDTO {
	var states []string
	if len(params.State) > 0 {
		states = make([]string, len(params.State))
		for index, state := range params.State {
			states[index] = string(state)
		}
	}

	return vaultservice.ListDTO{
		Filter: vaultservice.Filter{States: states},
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
	default:
		return sortInvalid
	}
}

// ToAccountListDTO reads the account page request.
func ToAccountListDTO(params oas.ListAccountsParams) accountservice.ListDTO {
	query := ToPageQuery(params.Limit, params.Page, string(params.Sort.Or("")))

	return accountservice.ListDTO{
		Pagination: accountservice.Pagination{SortBy: query.SortBy, Limit: query.Limit, Page: query.Page},
	}
}

// ToAuditListDTO reads the audit-event page request.
func ToAuditListDTO(params oas.ListAuditEventsParams) auditservice.ListDTO {
	query := ToPageQuery(params.Limit, params.Page, string(params.Sort.Or("")))

	return auditservice.ListDTO{
		Pagination: auditservice.Pagination{SortBy: query.SortBy, Limit: query.Limit, Page: query.Page},
	}
}

// ToVaultDecideDTO fixes the verdict the route stands for; the body carries
// nothing.
func ToVaultDecideDTO(vaultID uuid.UUID, decision vault.Decision) vaultservice.DecideDTO {
	return vaultservice.DecideDTO{VaultID: vaultID, Decision: string(decision)}
}
