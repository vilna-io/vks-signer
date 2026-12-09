// Package handlers implements every operation the signer contract declares,
// one file per resource. It reads requests through decode, answers through
// encode and problem, and holds no state of its own beyond the application
// ports it was composed from.
//
// # Hub pairing answers
//
// The pairing operations answer through the errorz catalog; a code a client
// sees is one of these. Begin and confirm refuse a token the Hub declined with
// pairing.token_refused (begin 400, confirm 422, where the client held a token
// the Hub had already disowned). A malformed token is pairing.token_malformed.
// An elapsed enrollment window is pairing.expired, and a confirm with nothing
// waiting is pairing.not_pending. A second begin while one pairing waits is
// pairing.already_pending, and a begin on a paired signer is
// pairing.already_paired. A Hub that cannot be reached is
// pairing.hub_unavailable. A Hub that answers from another relay address is
// pairing.hub_relay_mismatch, one that presents another identity key is
// pairing.hub_identity_mismatch, one that does not know this signer's key is
// pairing.hub_key_mismatch, and one that examined and refused the identity is
// pairing.identity_rejected. Cancel never fails on an absent pairing.
package handlers
