// Package hubclient owns the gRPC channel and the protobuf mapping for the
// Hub relay contract, and nothing else. It is the only package in this
// repository allowed to import the generated V1 relay bindings: everything
// above it — the supervisor, the session, the dispatch strands — speaks the
// product-owned vocabulary in internal/domain/pairing.
package hubclient
