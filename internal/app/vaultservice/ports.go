package vaultservice

import (
	"context"

	"github.com/vilna-io/vks-signer/internal/domain/backup"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
)

// BackupFacts is what the node's own backup tables say about the
// restorability of a vault's accounts, as the API process reads them: the
// rounds it confirmed, with their key sets, the seats of the copies it holds
// and, for an account it does not hold, the certificate file; and the
// recovery key issues each holder still holds, the node's own under self.
// Both read several tables, inside the caller's consistent read or unit.
// Nothing here is what a hub sent: only rows the signer process stored after
// it verified them.
//
// Implemented in internal/entrypoints/api over the backup and recovery key
// repositories.
type BackupFacts interface {
	ConfirmedRounds(ctx context.Context, vaultID ids.VaultID) ([]backup.ConfirmedRound, error)
	HeldIssues(ctx context.Context, vaultID ids.VaultID, self ids.SignerID) (backup.HeldIssues, error)
}

// LineageRequester asks the paired Hub for the complete lineage of one vault,
// through whichever session is attached. It never waits on the Hub: true means
// the request was handed to the session's outbound lane, false that no session
// is attached, the lane was full, or the same vault was asked about less than
// vault.LineageRequestInterval ago in this session. A refused request is
// simply not made: the Hub sends a lineage on connect too, and the next
// reaction that needs one asks again.
//
// Implemented in internal/workers/announcementresponder.
type LineageRequester interface {
	RequestLineage(vaultID ids.VaultID) bool
}

// ConflictReporter reports to the paired Hub a recorded conflict of one vault:
// two versions at the same depth with all their signed decisions. It never
// waits on the Hub, and false means the report was not handed to an attached
// session. A conflict stays recorded either way, and every session reports
// the recorded conflicts again when it attaches.
//
// Implemented in internal/workers/announcementresponder.
type ConflictReporter interface {
	ReportConflict(vaultID ids.VaultID, c vault.Conflict) bool
}
