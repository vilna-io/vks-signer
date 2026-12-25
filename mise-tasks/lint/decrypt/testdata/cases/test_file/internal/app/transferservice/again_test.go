package transferservice

import (
	"testing"

	"github.com/coinbase/cb-mpc-go/pkg/mpc"
)

func TestAgain(t *testing.T) {
	var r Restorer

	_ = r.library.RestoreShare()
	_ = mpc.PVEACPartyDecryptRow()
}
