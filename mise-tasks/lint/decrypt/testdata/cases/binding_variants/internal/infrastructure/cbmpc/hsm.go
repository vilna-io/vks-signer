package cbmpc

import "github.com/coinbase/cb-mpc-go/pkg/mpc"

func (b *Backend) Variants() {
	_ = mpc.PVEACPartyDecryptRowECIESP256HSM()
	_ = mpc.ECDSA2PAttachPrivateScalar()
	_ = mpc.ECDSAMPDetachPrivateScalar()
}
