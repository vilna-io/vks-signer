package transferservice

func (i *Issuer) Issue() []byte {
	_ = i.custody.OpenRecoveryKey()

	return i.library.DecryptRestorePart()
}
