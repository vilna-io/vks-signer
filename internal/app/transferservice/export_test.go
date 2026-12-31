package transferservice

import (
	"context"

	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
)

// Admitted is what admitting a frame came to, as a test compares it with
// the manifest door's answer.
type Admitted struct {
	Try     *transfer.Try
	Silent  transfer.Reason
	Refusal *transfer.Refusal
}

// Admit runs the admission AdmitManifest runs, without its answer.
func Admit(ctx context.Context, t *Transfers, a Admission) (Admitted, error) {
	result, err := t.admit(ctx, a)

	return Admitted{Try: result.try, Silent: result.silent, Refusal: result.refusal}, err
}

// JudgeStanding judges a target version on the node's memory of its vault,
// as the admission does.
//
//nolint:revive // the current final version, the reason it is silent, and its refusal.
func JudgeStanding(
	memory vault.Memory, targetHash string, self ids.SignerID,
) (vault.Version, transfer.Reason, transfer.Reason) {
	return standing(memory, targetHash, self)
}

// FirstLookSupersedes reports whether the switch's first look takes the certificate
// over the held account's state on memory's chain of its vault.
func FirstLookSupersedes(memory vault.Memory, held *account.Account, certificate *artifacts.AccountCertificate) bool {
	return supersedes(memory, held, certificate)
}
