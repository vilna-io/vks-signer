package other

import "github.com/vilna-io/vks-signer/internal/infrastructure/keyprotector"

type wrapper struct{ *keyprotector.RestoreCustodian }

type opener interface{ OpenRecoveryKey() []byte }

func Wrap(c *keyprotector.RestoreCustodian) opener { return wrapper{c} }
