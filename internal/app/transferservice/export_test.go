package transferservice

import (
	"context"

	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
)

// Admitted is what admitting a frame came to, as a test compares it across
// the two doors.
type Admitted struct {
	Try     *transfer.Try
	Signed  artifacts.RestoreRefusal
	Silent  transfer.Reason
	Refusal *transfer.Refusal
}

// Admit runs the admission both doors share, as the request door reaches it.
func Admit(ctx context.Context, t *Transfers, a Admission) (Admitted, error) {
	result, err := t.admit(ctx, a)

	return Admitted{Try: result.try, Signed: result.signed, Silent: result.silent, Refusal: result.refusal}, err
}

// JudgeStanding judges a target version on the node's memory of its vault,
// as both doors do.
func JudgeStanding(
	memory vault.Memory, targetHash string, self ids.SignerID,
) (vault.Version, transfer.Reason, artifacts.RestoreRefusal) {
	return standing(memory, targetHash, self)
}

// FirstLookSupersedes reports whether the switch's first look takes the certificate
// over the held account's state on memory's chain of its vault.
func FirstLookSupersedes(memory vault.Memory, held *account.Account, certificate *artifacts.AccountCertificate) bool {
	return supersedes(memory, held, certificate)
}

// TakesCopyVersion reports whether a copy naming copyVaultHash is made under a
// version of memory's chain the node reads the holders' keys of and that
// keeps target's seat rule, as the new holder's check of a copy judges it.
func TakesCopyVersion(
	memory vault.Memory, target vault.Version, base *artifacts.AccountCertificate, copyVaultHash string,
) bool {
	_, ok := copyVersionOf(restoring{memory: memory, target: target}, base,
		&artifacts.ShareBackup{VaultHash: copyVaultHash})

	return ok
}

// RecipientLookupBound is the longest the issuer waits for the hub's
// directory.
const RecipientLookupBound = recipientLookupBound
