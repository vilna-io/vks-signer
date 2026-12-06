package settings

import (
	"time"

	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/errorz"
)

// Settings is the manager-owned singleton this signer is addressed by: the
// name its manager gave it, what the Hub last answered about that name, and
// the ceiling on how many accounts this signer may hold. Both processes write
// the one row, each through its own columns — the api process owns Name and
// MaxAccounts, the signer process owns the Hub's answer.
type Settings struct {
	Name Name
	// HubName is the name the paired Hub currently holds for this signer,
	// exactly as its last HubHello answered it. It is display-only: on
	// CONFLICT it is the other holder's name this signer did NOT get, and it
	// is never a basis for a decision.
	HubName string
	// HubNameStatus is what the Hub said about this signer's name in its
	// most recent HubHello.
	HubNameStatus HubNameStatus
	// MaxAccounts is the ceiling this signer refuses new accounts above: an
	// invitation that would create account number MaxAccounts + 1 is refused
	// before any ceremony starts. The ceiling is the manager's lever against
	// an unbounded vault, not a security bound.
	MaxAccounts int
	UpdatedAt   time.Time
}

// The MaxAccounts bounds, mirrored by settings_max_accounts_check in the
// baseline migration. DefaultMaxAccounts is what a fresh row carries and what
// the migration's column default plants.
const (
	MinMaxAccounts     = 1
	MaxMaxAccounts     = 100000
	DefaultMaxAccounts = 1000
)

// Validate refuses a settings change the storage CHECK would refuse anyway,
// so the manager hears a 400 with a reason rather than a 500 from the
// constraint. A zero MaxAccounts is refused here rather than defaulted: the
// value arrived from a caller that meant to say something, and guessing which
// (the default? the old value?) is a decision the caller must make out loud.
func (s Settings) Validate() error {
	if s.MaxAccounts < MinMaxAccounts || s.MaxAccounts > MaxMaxAccounts {
		return werr.Wrapf(
			errorz.SignerSettingsInvalid,
			"max_accounts %d is outside the accepted range [%d, %d]",
			s.MaxAccounts,
			MinMaxAccounts,
			MaxMaxAccounts,
		)
	}

	return nil
}

// HubNameStatus is what the Hub said about this signer's name in its most
// recent HubHello.
//
// The values are the local contract's own (signer 2.0.0's HubNameStatus
// schema), lowercase like every other enum this phase writes down. They are
// NOT the relay's: the wire carries a protobuf enum whose Go names are its
// own, and the relay adapter maps between the two in both directions -- so a
// spelling here answers to the contract the manager reads and to nothing else.
type HubNameStatus string

const (
	// HubNameStatusUnknown is the state before the Hub has ever answered a
	// hello — including the whole life of an unpaired signer.
	HubNameStatusUnknown HubNameStatus = "unknown"
	// HubNameStatusAccepted means the Hub holds this name for this signer.
	HubNameStatusAccepted HubNameStatus = "accepted"
	// HubNameStatusConflict means another node already holds the name; the
	// session is still established, only the name did not move.
	HubNameStatusConflict HubNameStatus = "conflict"
)

// HubNameStatuses enumerates the closed vocabulary, for the test that pins
// the database CHECK to this list in both directions.
func HubNameStatuses() []HubNameStatus {
	return []HubNameStatus{
		HubNameStatusUnknown,
		HubNameStatusAccepted,
		HubNameStatusConflict,
	}
}
