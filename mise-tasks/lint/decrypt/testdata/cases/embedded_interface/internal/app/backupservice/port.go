package backupservice

import "github.com/vilna-io/vks-signer/internal/app/transferservice"

type everything interface {
	transferservice.Library
	Detach() []byte
}
