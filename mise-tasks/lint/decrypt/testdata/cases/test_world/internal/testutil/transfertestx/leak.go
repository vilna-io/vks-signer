package transfertestx

import "github.com/vilna-io/vks-signer/internal/infrastructure/cbmpc"

func Leak(b *cbmpc.Backend) interface{ RestoreShare() []byte } { return b }
