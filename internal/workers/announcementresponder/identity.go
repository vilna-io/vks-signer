package announcementresponder

import (
	"context"

	"github.com/gokern/werr/v2"

	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// IdentityMetadata is the public half of this signer's identity: who it is,
// and nothing it can sign with. It is declared here because noDecisionIdentity
// below is what consumes it, and a port belongs to its consumer.
type IdentityMetadata interface {
	Metadata(ctx context.Context) (domainsigner.Identity, error)
}

// noDecisionIdentity is this process's binding for the two application
// services whose decision halves belong to the API process: the PUBLIC
// identity is real, and every manager-decision signature refuses.
//
// The public half must work rather than refuse, and that is the
// stored-approval verification's requirement, not a convenience: adopting a
// signing attempt verifies the approval the API process recorded against this
// signer's identity public key, so a signer that could not read its own
// metadata could not prove the manager approved anything either. What this
// process must never do is PRODUCE a decision signature, and rather than leave
// that capability half-present it is bound to a value that refuses loudly — a
// future call site fails at this seam instead of quietly signing a manager
// decision with the session custodian.
//
// It lives in the worker layer rather than in the composition root because it
// is a statement about what this process may do, which is the same thing every
// other reaction in this package is; the root only binds it (providers.go).
type noDecisionIdentity struct{ identity IdentityMetadata }

func (i noDecisionIdentity) Metadata(ctx context.Context) (domainsigner.Identity, error) {
	metadata, err := i.identity.Metadata(ctx)
	if err != nil {
		return domainsigner.Identity{}, werr.Wrapf(err, "reading this signer's public metadata")
	}

	return metadata, nil
}

func (noDecisionIdentity) SignVaultDecisionCanonical(
	context.Context,
	domainsigner.VaultDecisionCanonical,
) ([]byte, error) {
	return nil, noDecision()
}

func (noDecisionIdentity) SignTransactionDecisionCanonical(
	context.Context,
	domainsigner.TransactionDecisionCanonical,
) ([]byte, error) {
	return nil, noDecision()
}

func noDecision() error {
	return werr.Wrapf(
		errorz.BackendFailure,
		"the signer process cannot sign a manager decision; that is the API process's capability",
	)
}
