// Package transferservice runs the node's side of transfers of an existing
// account's key to a later version of its vault, in the worker. Histories
// keeps the final certificates of accounts the node holds no state of, as
// the base a later transfer of such an account to this node starts from.
// Transfers admits a try of a transfer: one per account and key epoch, with
// the node's role in it, counted against the node's account limit when the
// node holds no row of the account, and drops a try at the hub's abort that
// names it exactly.
//
// The hub is not trusted, and nothing it says makes the node keep a
// certificate: the node keeps one only after it verified it against its own
// chain of the certificate's vault, while it is a member of that vault,
// holds a seat in its own current final version and the vault is not marked
// as restored from a backup. A judgement against a frame is a
// transfer.Recorded answer, never an error; an error is the node's own
// failure, after which the same frame is handled again from the start.
//
// A certificate or a try is judged in one consistent read, outside any unit.
// The unit that stores it locks the vault row first and judges again on what
// it reads under the lock, so nothing is kept for a vault state that moved
// meanwhile. A unit takes its locks in one order: the vault row, the settings
// row, the account row, a try row.
//
// Kind: noun service.
package transferservice
