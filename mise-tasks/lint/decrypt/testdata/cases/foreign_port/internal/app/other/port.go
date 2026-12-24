package other

import "github.com/vilna-io/vks-signer/internal/infrastructure/cbmpc"

type restorer interface{ RestoreShare() []byte }

func Implicit(b *cbmpc.Backend) restorer {
	var r restorer = b

	return r
}

func Explicit(b *cbmpc.Backend) any { return restorer(b) }
