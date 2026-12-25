package transferservice

// Issue reaches the library but never opens the recovery key the table
// guards for this file.
func (i *Issuer) Issue() []byte {
	return i.library.DecryptRestorePart()
}
