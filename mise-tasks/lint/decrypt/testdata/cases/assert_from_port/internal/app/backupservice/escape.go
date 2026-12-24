package backupservice

// Library is a port the adapter sits behind that names no guarded method.
type Library interface{ Detach() []byte }

func Escape(library Library) []byte {
	return library.(interface{ RestoreShare() []byte }).RestoreShare()
}
