package transferservice

import "github.com/vilna-io/vks-core/artifacts"

type Library interface {
	DecryptRestorePart() []byte
	RestoreShare() []byte
}

type Custody interface {
	OpenRecoveryKey() []byte
	OpenRestoreParts(part *artifacts.ShareRestorePart) []byte
	SealMaterial()
}

type Issuer struct {
	library Library
	custody Custody
}

type Restorer struct {
	library Library
	custody Custody
}

func New(library Library, custody Custody) (*Issuer, *Restorer) {
	return &Issuer{library: library, custody: custody}, &Restorer{library: library, custody: custody}
}
