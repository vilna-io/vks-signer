package mpc_test

import (
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"

	"github.com/vilna-io/vks-signer/internal/domain/mpc"
)

// signers returns count distinct signer ids. The values carry no meaning:
// ValidateSignable counts members and never reads one.
func signers(count int) []accessrule.SignerID {
	ids := make([]accessrule.SignerID, count)
	for i := range ids {
		ids[i] = uuid.New()
	}

	return ids
}

// TestValidateSignableCountsTheSmallestQuorumTheRuleAuthorizes walks the rule
// shapes this product can be asked to build an account under, valid ones and the
// two that vks-core accepts but no signing session could ever run.
//
// The refused pair is the whole point: accessrule.Validate lets a rule through
// whose smallest authorized set is a single signer, and such an account creates a
// key it can never use — the failure surfaces at the first signature, after the
// DKG, with an error about cb-mpc party names.
func TestValidateSignableCountsTheSmallestQuorumTheRuleAuthorizes(t *testing.T) {
	t.Parallel()

	three := signers(3)
	four := signers(4)

	cases := []struct {
		name    string
		rule    accessrule.Rule
		refused bool
	}{
		{
			name: "the demo rule: owner AND 1-of(limits, manager)",
			rule: accessrule.Rule{
				Required: three[:1], Optional: three[1:], Threshold: 1,
			},
			refused: false,
		},
		{
			name: "2-of-3",
			rule: accessrule.Rule{
				Required: nil, Optional: three, Threshold: 2,
			},
			refused: false,
		},
		{
			name: "two required signers and no optional ones",
			rule: accessrule.Rule{
				Required: four[:2], Optional: nil, Threshold: 0,
			},
			refused: false,
		},
		{
			name: "two required signers AND 1-of two optional ones",
			rule: accessrule.Rule{
				Required: four[:2], Optional: four[2:], Threshold: 1,
			},
			refused: false,
		},
		{
			name: "1-of-3: any single signer would sign alone",
			rule: accessrule.Rule{
				Required: nil, Optional: three, Threshold: 1,
			},
			refused: true,
		},
		{
			name: "1-of-2: any single signer would sign alone",
			rule: accessrule.Rule{
				Required: nil, Optional: three[:2], Threshold: 1,
			},
			refused: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			err := mpc.ValidateSignable(tc.rule)

			if !tc.refused {
				require.NoError(t, err)

				return
			}

			require.Error(t, err)
			require.ErrorIs(t, err, mpc.ErrAccessRuleInvalid)
		})
	}
}

// TestValidateSignableLeavesRuleValidationToVksCore pins the boundary the
// function's doc comment draws: it answers one question and does not become a
// second copy of accessrule.Validate, which would then have to be kept in step
// with it.
//
// The rule below is refused by accessrule.Validate — one signer is both
// required and optional — and accepted here, because its smallest authorized
// set still has two members. A caller runs both; neither stands in for the
// other.
func TestValidateSignableLeavesRuleValidationToVksCore(t *testing.T) {
	t.Parallel()

	both := signers(2)
	rule := accessrule.Rule{Required: both[:1], Optional: both, Threshold: 1}

	require.Error(t, rule.Validate(both), "vks-core was expected to refuse an overlapping rule")
	require.NoError(t, mpc.ValidateSignable(rule))
}

// TestMinSigningQuorumIsTwo states the constant on its own, because it is the
// number cb-mpc's own job validation enforces and not a threshold this
// repository is free to tune.
func TestMinSigningQuorumIsTwo(t *testing.T) {
	t.Parallel()

	require.Equal(t, 2, mpc.MinSigningQuorum)
}
