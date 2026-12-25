//go:build special

package backupservice

import "github.com/vilna-io/vks-signer/internal/infrastructure/cbmpc"

func Call(b *cbmpc.Backend) []byte { return b.RestoreShare() }
