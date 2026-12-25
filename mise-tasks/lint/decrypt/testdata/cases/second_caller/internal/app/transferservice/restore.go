package transferservice

func (r *Restorer) Restore() []byte {
	_ = r.custody.OpenRestoreParts(nil)
	_ = r.library.RestoreShare()

	return r.library.RestoreShare()
}
