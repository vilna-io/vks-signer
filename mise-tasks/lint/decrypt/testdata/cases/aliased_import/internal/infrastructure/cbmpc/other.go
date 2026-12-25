package cbmpc

import native "github.com/coinbase/cb-mpc-go/pkg/mpc"

func peek() [][]byte { return native.PVEACAggregateToRestoreRow() }
