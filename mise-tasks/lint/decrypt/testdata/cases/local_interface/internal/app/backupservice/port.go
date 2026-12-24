package backupservice

type restorer interface{ RestoreShare() []byte }
