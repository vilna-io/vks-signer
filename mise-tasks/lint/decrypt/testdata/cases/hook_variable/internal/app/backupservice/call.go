package backupservice

import "github.com/vilna-io/vks-signer/internal/app/transferservice"

func Call() []byte { return transferservice.Hook() }
