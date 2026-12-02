package errorz_test

import (
	"testing"

	"github.com/stretchr/testify/require"
	signeroas "github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/errorz"
)

// contractCount is the size of the contract's x-codes vocabulary at the
// vendored tag (immutable local-auth contract candidate), restated as a number so that the list and the
// registry cannot grow apart by a silent edit on either side: a code added
// under one roof and not the other now fails here instead of surfacing as an
// HTTP answer no client can match (or a client match no failure produces).
const contractCount = 79

// The contract pin. `declared()` in errorz_test.go already holds the
// vocabulary this package promises, and the completeness test holds the
// registry against it; this test closes the triangle against the OTHER
// publisher of the same vocabulary -- the oas.ProblemCodes list generated from
// the Problem schema's x-codes extension in vks-openapi/signer (the pinned tag
// go.mod requires, vendored). Hand-writing a third list here would be the
// tautology all over again, so the comparison is set-to-set.
//
// Both directions fail: a sentinel without an x-codes row ships a code no
// client ever sees declared, and an x-codes row without a sentinel documents a
// failure this service cannot answer with.
func TestTheRegistryIsExactlyTheContractVocabulary(t *testing.T) {
	t.Parallel()

	require.Len(t, signeroas.ProblemCodes, contractCount,
		"the contract's x-codes list changed size; move the two vocabularies together")

	registry := errorz.Registry()
	contract := make(map[string]struct{}, len(signeroas.ProblemCodes))
	for _, code := range signeroas.ProblemCodes {
		_, duplicate := contract[code]
		require.False(t, duplicate, "the contract lists %s twice", code)

		contract[code] = struct{}{}
	}

	declared := make(map[string]struct{}, len(registry))
	for _, sentinel := range registry {
		declared[sentinel.Code()] = struct{}{}
	}

	require.Len(t, declared, contractCount,
		"the registry holds %d codes and the contract names %d", len(declared), contractCount)
	require.Equal(t, contract, declared,
		"the codes this package declares are not the codes the contract publishes")
}
