package backup

// Signed is one signed canonical artifact as this package stores it: the
// canonical bytes and the identity signature standing over them. The layers
// that store and send it convert it from and to their own pair types at their
// edge; nothing here re-encodes or re-signs it.
type Signed struct {
	Canonical         []byte
	IdentitySignature []byte
}
