package rpcsourceservice

import (
	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/rpcsource"
)

// replacementConfig validates the whole replacement before any storage write.
func replacementConfig(dto ReplaceDTO) (rpcsource.Config, error) {
	err := rpcsource.Validate(dto.ChainGID, dto.Config)
	if err != nil {
		return rpcsource.Config{}, werr.Wrapf(err, "validating RPC replacement")
	}

	return dto.Config, nil
}
