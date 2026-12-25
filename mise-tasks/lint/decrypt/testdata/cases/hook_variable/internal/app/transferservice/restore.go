package transferservice

// Hook keeps the one permitted reference as a value anyone can call.
var Hook func() []byte

func (r *Restorer) Restore() {
	_ = r.custody.OpenRestoreParts(nil)

	Hook = r.library.RestoreShare
}
