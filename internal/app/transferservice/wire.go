//go:build wireinject

package transferservice

import "github.com/google/wire"

// ProviderSet is the admission of change runs in the signer process: the
// service and every port it reads and writes through but Descriptors and
// ShareReader, which the composition root binds to the crypto backend and
// the share custody it links.
var ProviderSet = wire.NewSet(
	New,
	wire.Struct(new(Params), "*"),

	ProvideManager,
	ProvideVaultLocker,
	ProvideVersions,
	ProvideSettings,
	ProvideAccounts,
	ProvideEpochs,
	ProvideShares,
	ProvideCertificates,
	ProvideCounts,
	ProvideRuns,
	ProvideTransactions,
	ProvideIdentity,
	ProvideSigner,
	ProvideAuditor,
)
