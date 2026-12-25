package cbmpc

import "github.com/coinbase/cb-mpc-go/pkg/mpc"

type Backend struct{}

func (b *Backend) DecryptRestorePart() []byte { return mpc.PVEACPartyDecryptRow() }

func (b *Backend) RestoreShare() []byte {
	_ = mpc.PVEACAggregateToRestoreRow()

	return mpc.ECDSAMPAttachPrivateScalar()
}
