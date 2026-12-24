package backupservice

func Escape(value any) []byte {
	switch restorer := value.(type) {
	case interface{ RestoreShare() []byte }:
		return restorer.RestoreShare()
	default:
		return nil
	}
}
