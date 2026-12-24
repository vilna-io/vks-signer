package transferservice

func (r *Restorer) Restore() []byte {
	_ = r.custody.OpenRestoreParts(nil)

	return r.library.RestoreShare()
}
