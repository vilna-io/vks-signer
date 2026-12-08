package transactioncontextservice

import "github.com/vilna-io/vks-signer/internal/view"

// GetResp is an independent read result, never a signing input or stored snapshot.
type GetResp struct {
	Item view.TransactionContextView
}
