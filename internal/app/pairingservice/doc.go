// Package pairingservice owns the singleton Hub relationship: the one
// in-memory enrollment attempt an API process may hold, the short Hub exchange
// that produces it, and the committed pairing it becomes.
//
// This is the only use case in the API process that opens a call to the Hub at
// all. The long-lived Hub session belongs to the
// signer process; nothing here holds a connection.
//
// Kind: noun service.
package pairingservice
