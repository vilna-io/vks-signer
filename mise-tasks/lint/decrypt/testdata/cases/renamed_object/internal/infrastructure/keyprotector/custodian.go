package keyprotector

type SignerCustodian struct{ restore *RestoreCustodian }

func (c *SignerCustodian) Restore() *RestoreCustodian { return c.restore }

type RecoveryCustodian struct{}

// Unseal is the guarded opener under a name the table does not hold.
func (r *RecoveryCustodian) Unseal() []byte { return nil }
