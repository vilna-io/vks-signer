// Package cbmpc isolates cb-mpc-go behind signer-owned request, result and
// transport types. Application orchestration declares capabilities at its
// consuming interfaces rather than importing the native library.
//
// Key material is secret. Blob redacts its contents and Material retains
// ownership instead of exposing a raw byte slice. Party identifiers, message
// sizes, digest indices and error codes are non-secret protocol metadata.
package cbmpc
