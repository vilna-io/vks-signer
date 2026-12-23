package vaultservice

import (
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
)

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
