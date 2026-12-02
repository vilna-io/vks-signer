package decode

import (
	"github.com/google/uuid"
	"github.com/vilna-io/vks-openapi/signer/oas"

	transactionservice "github.com/vilna-io/vks-signer/internal/app/transaction_service"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
)

// ToTransactionListDTO reads the filtered transaction page request.
func ToTransactionListDTO(params oas.ListTransactionsParams) transactionservice.ListDTO {
	var states []string
	if len(params.State) > 0 {
		states = make([]string, len(params.State))
		for index, state := range params.State {
			states[index] = string(state)
		}
	}

	query := ToPageQuery(params.Limit, params.Page, "")
	query.SortBy = transactionSort(params.Sort.Or(""))

	return transactionservice.ListDTO{
		Filter: transactionservice.Filter{
			States: states,
		},
		Pagination: transactionservice.Pagination{
			SortBy: query.SortBy, Limit: query.Limit, Page: query.Page,
		},
	}
}

// ToTransactionDecideDTO reads one decision request. Neither action carries a
// body: the path fixes the verdict, so what this builds is the identifier the
// route published beside the word the route chose, both raw — the service's
// own mapper is where they become domain values.
func ToTransactionDecideDTO(
	transactionID uuid.UUID,
	decision transactiondomain.Decision,
) transactionservice.DecideDTO {
	return transactionservice.DecideDTO{
		TransactionID: transactionID,
		Decision:      string(decision),
	}
}
