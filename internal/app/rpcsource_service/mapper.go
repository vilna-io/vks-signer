package rpcsource_service

import (
	"fmt"

	"github.com/vilna-io/vks-signer/internal/domain/rpcsource"
)

// replacementConfig validates the whole replacement before any storage write.
func replacementConfig(dto ReplaceDTO) (rpcsource.Config, error) {
	err := rpcsource.Validate(dto.ChainGID, dto.Config)
	if err != nil {
		return rpcsource.Config{}, fmt.Errorf("validating RPC replacement: %w", err)
	}

	return dto.Config, nil
}
