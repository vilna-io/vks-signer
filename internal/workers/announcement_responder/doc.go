// Package announcement_responder handles admitted relay announcements using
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
// Certificate verification includes deriving the account address from its
// public key. The required chain-family implementations are linked into this
// binary; that check is never skipped.
package announcement_responder
