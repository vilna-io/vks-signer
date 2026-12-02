// Package keyprotector implements envelope encryption for local signer
// secrets: each object gets a fresh data key wrapped by a key derived from a
// file-backed master key. Losing that master key prevents decryption.
package keyprotector
