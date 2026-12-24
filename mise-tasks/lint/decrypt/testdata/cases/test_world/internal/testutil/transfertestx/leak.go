package transfertestx

import (
	"github.com/vilna-io/vks-signer/internal/app/transferservice"
	"github.com/vilna-io/vks-signer/internal/infrastructure/cbmpc"
)

func Leak(b *cbmpc.Backend) transferservice.Library { return b }
