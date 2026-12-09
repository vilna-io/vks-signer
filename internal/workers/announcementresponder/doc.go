// Package announcementresponder handles admitted relay announcements using
// committed local state. Transport owns scheduling, concurrency and the session
// loop; this package returns response frames, not manager decisions.
//
// Vault and transaction decisions come only from explicit manager actions via
// the API. Redelivery returns stored canonical bytes and signatures without
// signing again. Certificate acceptance is signed once and then replayed.
//
// CeremonyAbort terminates an attempt, not its account. Expiry and protocol
// failures can also terminate an attempt; none implies account failure.
// The account remains PROVISIONING until an account-level outcome is known.
//
// Poison: an input that can never succeed is not retried without end. A reaction
// that fails is logged and left due on the Hub, which announces it again, and the
// attempt it belongs to carries a lease and a terminal state, so a message that
// cannot be handled ends its attempt or expires with the lease. The envelopes
// the relay retransmits are released by the Hub's stored receipt or by the end of
// their attempt, and each pass is bounded in offers, inspections and bytes.
//
// The relay keeps the retained envelopes and the retry cadence in memory, as
// advisory state: they belong to attempts whose native computation cannot survive
// a restart, which boot reports as lost, so a restarted process holds none and
// has nothing to retransmit. The loop that drives retransmission lives in
// transport/announcementresponder; this package starts no goroutine of its own.
//
// Certificate verification includes deriving the account address from its
// public key. The required chain-family implementations are linked into this
// binary; that check is never skipped.
package announcementresponder
