package keyprotector

import (
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/envelope"
)

type RestoreCustodian struct{ recovery *RecoveryCustodian }

func (c *RestoreCustodian) OpenRecoveryKey() []byte { return c.recovery.Unseal() }

func (c *RestoreCustodian) OpenRestoreParts(part *artifacts.ShareRestorePart) []byte {
	_ = envelope.OpenRestorePart()

	return part.Open()
}

func (c *RestoreCustodian) SealMaterial() {}
