package transfer_test

import (
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
)

// A self-test's request reads back as it was stored, the quorum in its
// order, and bytes that are not one are refused.
func TestASelfTestRequestReadsBackAsStored(t *testing.T) {
	t.Parallel()

	stored := transfer.StoredSelfTest{
		Challenge: []byte("a challenge"), Run: ids.AttemptID(uuid.New()),
		Quorum: []ids.SignerID{ids.NewSignerID(), ids.NewSignerID()},
	}

	read, err := transfer.DecodeSelfTestRequest(transfer.SelfTestRequestBytes(stored))
	require.NoError(t, err)
	require.Equal(t, stored, read)

	_, err = transfer.DecodeSelfTestRequest([]byte("not a request"))
	require.ErrorIs(t, err, transfer.ErrSelfTestRequestMalformed)
}

// The self-test cap is one per minimal quorum containing the node per run
// the run count admits, within the account's bound: two of the three
// quorums of two of three, six of a rule that requires the node beside two
// of four others, and none for a node no quorum contains.
func TestTheSelfTestCapCountsTheNodesMinimalQuorums(t *testing.T) {
	t.Parallel()

	signers := make([]accessrule.SignerID, 5)
	for index := range signers {
		signers[index] = uuid.New()
	}

	self := ids.SignerID(signers[0])

	twoOfThree := accessrule.Rule{Optional: signers[:3], Threshold: 2}.Canonicalize()
	limit, err := transfer.SelfTestCap(twoOfThree, self)
	require.NoError(t, err)
	require.Equal(t, 2*account.MaxRunsPerCount, limit)

	required := accessrule.Rule{Required: signers[:1], Optional: signers[1:], Threshold: 2}.Canonicalize()
	limit, err = transfer.SelfTestCap(required, self)
	require.NoError(t, err)
	require.Equal(t, 6*account.MaxRunsPerCount, limit)
	require.LessOrEqual(t, limit, account.MaxSelfTestsPerCount)

	threeOfFive := accessrule.Rule{Optional: signers, Threshold: 3}.Canonicalize()
	limit, err = transfer.SelfTestCap(threeOfFive, ids.NewSignerID())
	require.NoError(t, err)
	require.Zero(t, limit, "a node in no quorum was given self-tests")
}
