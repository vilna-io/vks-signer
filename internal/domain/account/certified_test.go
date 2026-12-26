package account_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/account"
)

func state(hash string, keyEpoch uint64, chainIndex int) account.CertifiedState {
	return account.CertifiedState{CertificateHash: hash, KeyEpoch: keyEpoch, ChainIndex: chainIndex}
}

// A certificate supersedes the current one when its key epoch is higher and
// its version is not earlier on the node's chain.
func TestSupersedes(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		current, next account.CertifiedState
		want          bool
	}{
		{"a higher epoch of a later version", state("h0", 0, 0), state("h1", 1, 1), true},
		{"a higher epoch of the same version", state("h1", 1, 1), state("h2", 2, 1), true},
		{"a higher epoch of an earlier version", state("h1", 1, 1), state("h2", 2, 0), false},
		{"a lower epoch of a later version", state("h2", 2, 1), state("h1", 1, 2), false},
		{"the same certificate", state("h1", 1, 1), state("h1", 1, 1), false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			require.Equal(t, tc.want, account.Supersedes(tc.current, tc.next))
		})
	}
}

// The current certificate does not depend on the order the certificates are
// read in: the rule is applied in ascending key epoch, and two different
// certificates at one key epoch are refused before any is taken.
func TestCurrentOfAppliesTheRuleInKeyEpochOrder(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		states  []account.CertifiedState
		want    string
		wantErr error
	}{
		{"one certificate", []account.CertifiedState{state("h0", 0, 0)}, "h0", nil},
		{"a later certificate", []account.CertifiedState{state("h0", 0, 0), state("h1", 1, 1)}, "h1", nil},
		{"siblings of one version", []account.CertifiedState{
			state("h0", 0, 0), state("h1", 1, 1), state("h2", 2, 1),
		}, "h2", nil},
		// A certificate of an earlier version never becomes current.
		{"a later epoch of an earlier version", []account.CertifiedState{
			state("h0", 0, 1), state("h1", 1, 0),
		}, "h0", nil},
		{"one certificate twice", []account.CertifiedState{state("h0", 0, 0), state("h0", 0, 0)}, "h0", nil},
		{"two certificates at one epoch", []account.CertifiedState{
			state("h1", 1, 1), state("h1'", 1, 1),
		}, "", account.ErrCertificatesConflict},
		// One certificate at two places on the chain is a conflict too: a
		// certificate names one version.
		{"one certificate at one epoch with two chain indexes", []account.CertifiedState{
			state("h1", 1, 1), state("h1", 1, 2),
		}, "", account.ErrCertificatesConflict},
		{"two certificates at one epoch beside a later one", []account.CertifiedState{
			state("h1", 1, 1), state("h1'", 1, 1), state("h2", 2, 2),
		}, "", account.ErrCertificatesConflict},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			for _, input := range permutations(tc.states) {
				got, err := account.CurrentOf(input)
				if tc.wantErr != nil {
					require.ErrorIs(t, err, tc.wantErr, "input %v", input)

					continue
				}

				require.NoError(t, err, "input %v", input)
				require.Equal(t, tc.want, got.CertificateHash, "input %v", input)
			}
		})
	}

	t.Run("nothing", func(t *testing.T) {
		t.Parallel()

		_, err := account.CurrentOf(nil)
		require.ErrorIs(t, err, account.ErrNoCertifiedState)
	})
}

func permutations(states []account.CertifiedState) [][]account.CertifiedState {
	if len(states) <= 1 {
		return [][]account.CertifiedState{append([]account.CertifiedState(nil), states...)}
	}

	var result [][]account.CertifiedState

	for i := range states {
		rest := make([]account.CertifiedState, 0, len(states)-1)
		rest = append(rest, states[:i]...)
		rest = append(rest, states[i+1:]...)

		for _, tail := range permutations(rest) {
			result = append(result, append([]account.CertifiedState{states[i]}, tail...))
		}
	}

	return result
}
