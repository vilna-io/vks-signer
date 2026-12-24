package other

import "github.com/vilna-io/vks-signer/internal/infrastructure/cbmpc"

type restorer interface{ RestoreShare() []byte }

func use[T restorer](T) []byte { return nil }

func Call(b *cbmpc.Backend) []byte { return use(b) }
