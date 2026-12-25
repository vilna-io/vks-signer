package backupservice

import "github.com/vilna-io/vks-signer/internal/app/transferservice"

func Escape(value any) bool {
	_, ok := value.(transferservice.Library)

	return ok
}
