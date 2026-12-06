// Package configs holds centralized code-generation directives for
// config-driven generators (sqlc, mockery). Per-file generators (wire, go-enum)
// keep their directive next to the type or interface they generate for, not
// here.
//
// ogen is not among them: the HTTP contract is its own artifact with its own
// toolchain and version, and this service consumes the Go package generated
// from it as an ordinary module.
package configs
