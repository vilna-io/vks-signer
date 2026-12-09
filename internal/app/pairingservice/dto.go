package pairingservice

import (
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/view"
)

// GetResp is the singleton Hub relationship: the state this signer is in, and
// the committed pairing when there is one.
//
// The state is handed out explicitly rather than left for a caller to read off
// a nil Item. Nil is what the storage seam answers, but what that absence
// MEANS is this service's word to give, not an inference every caller redoes —
// and it is a state, not a failure, which is why this read is Get rather than
// Find.
//
// Committed is non-nil exactly when State is paired; the pending attempt is a
// separate read, because it lives in this process's memory rather than in the
// row.
type GetResp struct {
	State     pairing.State
	Committed *view.HubPairingView
}

// HubResp is the Hub relationship in one read: the state this signer is in, the
// committed pairing when it is paired and the pending attempt when this
// process holds one. Committed is non-nil exactly when State is paired.
type HubResp struct {
	State     pairing.State
	Committed *view.HubPairingView
	Pending   *view.PendingHubPairingView
}

// PendingResp is the one in-memory enrollment attempt this process may hold,
// or a nil Item when it holds none. Absence is a state here too: an API
// restart loses the attempt, which is exactly what the projection then
// reports.
type PendingResp struct {
	Item *view.PendingHubPairingView
}

// BeginResp is the Hub projection a manager confirms. The enrollment token is
// absent from it by construction: this value reaches a browser, and the token
// never does.
type BeginResp struct {
	Item view.PendingHubPairingView
}

// ConfirmResp is the committed singleton, as stored.
type ConfirmResp struct {
	Item view.HubPairingView
}

// StatusResp contains only the pairing fields exposed in node status.
type StatusResp struct {
	State   pairing.State
	Pending bool
}
