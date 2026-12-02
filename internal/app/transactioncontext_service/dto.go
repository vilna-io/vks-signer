package transactioncontext_service

import tc "github.com/vilna-io/vks-signer/internal/domain/transactioncontext"

// GetResp is an independent read result, never a signing input or stored snapshot.
type GetResp struct {
	IntentHash string
	Items      []tc.Item
}
