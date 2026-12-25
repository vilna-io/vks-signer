package transfer_test

import (
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"

	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
)

func fiveSigners() []ids.SignerID {
	list := make([]ids.SignerID, 5)
	for i := range list {
		list[i] = ids.NewSignerID()
	}

	return list
}

// ruleOf is a rule over the signers: the first required are required, the rest
// optional, with the threshold over the optional ones.
func ruleOf(signers []ids.SignerID, required, threshold int) accessrule.Rule {
	rule := accessrule.Rule{Threshold: threshold}

	for i, signer := range signers {
		if i < required {
			rule.Required = append(rule.Required, signer.UUID())
		} else {
			rule.Optional = append(rule.Optional, signer.UUID())
		}
	}

	return rule
}

// A self-test runs only for a minimal quorum of the target version's rule
// that contains the node, and the quorum is judged as a set: it comes back
// sorted, and a set that is not minimal, not authorized, has a repeat or
// lacks the node is refused.
func TestQuorumOfAcceptsOnlyAMinimalQuorumThatContainsTheNode(t *testing.T) {
	t.Parallel()

	signers := fiveSigners()
	self, second, third, fourth := signers[0], signers[1], signers[2], signers[3]
	rule := ruleOf(signers, 0, 3)
	got, ok := transfer.QuorumOf(rule, []ids.SignerID{third, self, second}, self)
	require.True(t, ok)
	require.Equal(t,
		slices.SortedFunc(slices.Values([]ids.SignerID{self, second, third}), ids.SignerID.Compare), got)

	_, ok = transfer.QuorumOf(rule, []ids.SignerID{second, third, fourth}, self)
	require.False(t, ok, "a quorum without the node")

	_, ok = transfer.QuorumOf(rule, []ids.SignerID{self, second}, self)
	require.False(t, ok, "a set the rule does not authorize")

	_, ok = transfer.QuorumOf(rule, []ids.SignerID{self, second, third, fourth}, self)
	require.False(t, ok, "an authorized set that is not minimal")

	_, ok = transfer.QuorumOf(rule, []ids.SignerID{self, self, second}, self)
	require.False(t, ok, "a set that names a signer twice")

	required := ruleOf(signers[:3], 1, 1)

	_, ok = transfer.QuorumOf(required, []ids.SignerID{signers[1], signers[2]}, signers[1])
	require.False(t, ok, "a set without the required signer")

	got, ok = transfer.QuorumOf(required, []ids.SignerID{signers[1], signers[0]}, signers[1])
	require.True(t, ok)
	require.ElementsMatch(t, []ids.SignerID{signers[0], signers[1]}, got)
}

// The cap on the self-tests of one account and key epoch counts only the
// quorums the node itself may run, each over the tries and operations the
// budget allows.
func TestSelfTestCapCountsTheQuorumsThatContainTheNode(t *testing.T) {
	t.Parallel()

	signers := fiveSigners()
	perQuorum := transfer.SelfTestTryBudget * transfer.SelfTestOperations

	cases := []struct {
		name    string
		rule    accessrule.Rule
		self    ids.SignerID
		quorums int
	}{
		{"3-of-5", ruleOf(signers, 0, 3), signers[0], 6},
		{"2-of-3", ruleOf(signers[:3], 0, 2), signers[0], 2},
		{"2-of-5", ruleOf(signers, 0, 2), signers[0], 4},
		{"a required node with 2 of 4 optional", ruleOf(signers, 1, 2), signers[0], 6},
		{"a node outside the rule", ruleOf(signers[:3], 0, 2), signers[4], 0},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := transfer.SelfTestCap(tc.rule, tc.self)
			require.NoError(t, err)
			require.Equal(t, tc.quorums*perQuorum, got)
		})
	}

	_, err := transfer.SelfTestCap(accessrule.Rule{Threshold: 9}, signers[0])
	require.ErrorIs(t, err, accessrule.ErrRuleInvalid)
}

// A count of self-tests lives exactly as long as the longest window a
// transfer manifest may have. A manifest may be created up to the 5-minute
// future-skew allowance ahead of the node's clock, so a try's window can
// outlast the count it starts by at most that much; a self-test in that tail
// starts a new count.
func TestASelfTestCountLivesForTheLongestTransferWindow(t *testing.T) {
	t.Parallel()

	require.Equal(t, time.Duration(artifact.TransferMaxWindowMs)*time.Millisecond, transfer.SelfTestCountLifetime)

	taken := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	require.Equal(t, taken.Add(transfer.SelfTestCountLifetime), transfer.SelfTestCountEnd(taken))
}
