package transaction_service

import (
	"context"

	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
)

// Identity is the whole identity surface a manager's transaction decision
// needs: who this signer is, and the ONE signature a transaction approval
// carries.
//
// It is deliberately not a general signing capability, and it is deliberately
// not the invitation service's port either: the custodian signs a named domain
// per method, so a bug here cannot produce bytes that verify as a manifest
// acceptance.
//
// The private key never crosses this boundary. This service builds the
// artifact, hands over its canonical bytes and sets the signature it gets back.
type Identity interface {
	Metadata(ctx context.Context) (domainsigner.Identity, error)
	SignTransactionDecisionCanonical(
		ctx context.Context,
		value domainsigner.TransactionDecisionCanonical,
	) ([]byte, error)
}
