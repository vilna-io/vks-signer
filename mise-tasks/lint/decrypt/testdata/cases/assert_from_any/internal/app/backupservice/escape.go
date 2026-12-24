package backupservice

func Escape(value any) []byte {
	restorer, ok := value.(interface{ DecryptRestorePart() []byte })
	if !ok {
		return nil
	}

	return restorer.DecryptRestorePart()
}
