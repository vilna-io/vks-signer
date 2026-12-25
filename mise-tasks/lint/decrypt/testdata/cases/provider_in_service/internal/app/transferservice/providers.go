package transferservice

import "github.com/vilna-io/vks-signer/internal/infrastructure/cbmpc"

func ProvideTransferLibrary(b *cbmpc.Backend) Library { return b }
