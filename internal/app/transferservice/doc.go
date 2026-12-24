// Package transferservice runs the node's side of transfers of an existing
// account's key to a later version of its vault, in the worker. Histories
// keeps the final certificates of accounts the node holds no state of, as
// the base a later transfer of such an account to this node starts from.
//
// The hub is not trusted, and nothing it says makes the node keep a
// certificate: the node keeps one only after it verified it against its own
// chain of the certificate's vault, while it is a member of that vault,
// holds a seat in its own current final version and the vault is not marked
// as restored from a backup. A judgement against a frame is a
// transfer.Recorded answer, never an error; an error is the node's own
// failure, after which the same frame is handled again from the start.
//
// A certificate is verified in one consistent read, outside any unit. The
// unit that stores it locks the vault row first and judges the vault again on
// what it reads under the lock, so a certificate is never kept for a vault
// state that moved meanwhile.
//
// Kind: noun service.
package transferservice
