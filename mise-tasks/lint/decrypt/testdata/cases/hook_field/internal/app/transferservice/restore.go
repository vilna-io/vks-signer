package transferservice

// Hooks keeps the one permitted reference in a field anyone can call.
type Hooks struct{ Restore func() []byte }

func (r *Restorer) Wire(hooks *Hooks) {
	_ = r.custody.OpenRestoreParts(nil)

	hooks.Restore = r.library.RestoreShare
}
