package keyprotector

type SignerCustodian struct{ restore *RestoreCustodian }

func (c *SignerCustodian) Restore() *RestoreCustodian { return c.restore }

type RecoveryCustodian struct{}

func (r *RecoveryCustodian) Open() []byte { return nil }
