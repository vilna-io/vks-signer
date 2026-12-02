//go:build wireinject

package audit_service

import "github.com/google/wire"

// CoreProviderSet is everything both processes compose alike: the storage
// seam, the read transaction boundary, the projection mapper and the service
// itself. The identity is not in it — the two processes sign the chain with
// different custodians (providers.go).
//
//nolint:gochecknoglobals // wire resolves provider sets from package-level values.
var CoreProviderSet = wire.NewSet(
	New,
	NewRespMapper,

	ProvideRepository,
	ProvideManager,
)

// ProviderSet is the manager-facing API process's graph: the core plus the API
// custodian's signature.
//
//nolint:gochecknoglobals // wire resolves provider sets from package-level values.
var ProviderSet = wire.NewSet(CoreProviderSet, ProvideAPIIdentity)

// SignerProviderSet is the signer process's graph: the core signed by the
// signer custodian, plus the standalone append that has no use case's
// transaction to ride along with (record.go).
//
//nolint:gochecknoglobals // wire resolves provider sets from package-level values.
var SignerProviderSet = wire.NewSet(
	CoreProviderSet,
	ProvideSignerIdentity,
	ProvideRecordManager,
	NewRecords,
)

var AuthenticatedProviderSet = wire.NewSet(ProvideAuthorizer,
	NewAuthenticated,
	NewRespMapper,

	ProvideRepository,
	ProvideManager, ProvideAPIIdentity)
