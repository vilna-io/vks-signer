package cbmpc

import "github.com/coinbase/cb-mpc-go/pkg/mpc"

// Detach is a binding call whose name marks no decryption.
func (b *Backend) Detach() []byte { return mpc.ECDSAMPDetachPrivateScalar() }
