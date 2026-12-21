// Package hubclient owns the gRPC channel and the protobuf mapping for the
// Hub relay session, and nothing else. It shares the generated relay bindings
// only with the other Hub adapters in internal/infrastructure (enrollment and
// the support policy) and the test fixtures that stand in for a Hub:
// everything above them -- the supervisor, the session, the dispatch strands
// -- speaks the product-owned vocabulary in internal/domain/pairing.
package hubclient
