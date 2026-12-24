package backupservice

// unrelated shares a guarded method's name, not its signature: no adapter
// value can be asserted to it.
type unrelated interface{ RestoreShare(attempt int) error }

func Call(value unrelated) error { return value.RestoreShare(1) }
