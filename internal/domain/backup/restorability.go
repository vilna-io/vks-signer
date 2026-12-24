package backup

import (
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// HeldIssues are the recovery key issues each signer of a vault still holds:
// for another holder, the held issues of the newest announcement the node
// verified from it; for the node itself, the issues of its own keys. Each
// list is ascending.
type HeldIssues map[ids.SignerID][]uint64

// ConfirmedRound is what a confirmed round of a vault tells about its
// account's restorability: the version and recovery key set it ran under,
// the seats whose copies the node holds of it, and the account certificate's
// file when the node does not hold the account itself (nil otherwise).
type ConfirmedRound struct {
	AccountID       ids.AccountID
	RoundID         ids.RoundID
	VaultHash       string
	Keys            []artifacts.RecoveryKeySetEntry
	Seats           []string
	CertificateFile []byte
}
