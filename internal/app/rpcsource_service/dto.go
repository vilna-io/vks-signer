package rpcsource_service

import "github.com/vilna-io/vks-signer/internal/domain/rpcsource"

// ReplaceDTO carries a complete owner-selected configuration, not a partial patch.
type ReplaceDTO struct {
	ChainGID string
	Config   rpcsource.Config
}
