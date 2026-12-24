package cbmpc

import "github.com/coinbase/cb-mpc-go/pkg/mpc"

func (b *Backend) Peek() []byte { return mpc.PVEACPartyDecryptRow() }
