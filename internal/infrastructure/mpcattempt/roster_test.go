package mpcattempt_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/account"
)

func TestUsableForRefusesAbandoned(t *testing.T) {
	t.Parallel()

	for _, kind := range account.AttemptKindValues() {
		require.False(t, account.MaterialStateAbandoned.UsableFor(kind),
			"abandoned material was usable for %s", kind)
	}
}
