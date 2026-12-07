//go:build wireinject

package auditservice

import "github.com/google/wire"

// ChainProviderSet is the chain's writer and its storage seam. The identity is
// not in it — the two processes sign the chain with different custodians
// (providers.go).
var ChainProviderSet = wire.NewSet(
	NewChain,

	ProvideChainRepository,
)

// ProviderSet is the manager-facing API process's graph: the chain signed by
// the API custodian, and the authorized listing of it.
var ProviderSet = wire.NewSet(
	ChainProviderSet,
	ProvideAPIIdentity,

	New,
	NewRespMapper,

	ProvideAuthorizer,
	ProvideEventReader,
	ProvideManager,
)

// SignerProviderSet is the signer process's graph: the chain signed by the
// signer custodian, plus the standalone append that has no use case's
// transaction to ride along with (record.go).
var SignerProviderSet = wire.NewSet(
	ChainProviderSet,
	ProvideSignerIdentity,
	ProvideRecordManager,
	NewRecords,
)
