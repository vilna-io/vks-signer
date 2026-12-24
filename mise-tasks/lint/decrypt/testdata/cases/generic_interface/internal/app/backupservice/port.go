package backupservice

type getter[T any] interface{ RestoreShare() T }

func Use(value getter[[]byte]) { _ = value }
