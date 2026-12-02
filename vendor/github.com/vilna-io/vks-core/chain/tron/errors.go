package tron

import "errors"

// ErrExpirationInvalid means an intent's expiration window is unusable on
// the network: ExpirationUnixMs not past TimestampUnixMs, a timestamp
// before the epoch, or a window wider than MaxExpiration, the 24-hour bound
// java-tron itself enforces. It is the one sentinel this package keeps:
// every other refusal it used to carry its own prefixed twin of --
// ErrIntentInvalid, ErrRecipientInvalid, ErrPublicKeyMalformed,
// ErrAssemblyFailed, ErrPlanMismatch -- lives in the chain package now, and
// every wrap in this module names those shared sentinels, so a caller
// branches with errors.Is on shared errors across families. Tron nodes
// refuse stale-or-distant transactions on their own clock, which is why
// the bound is a package constant and Deadline reports it.
var ErrExpirationInvalid = errors.New("tron: expiration is invalid")
