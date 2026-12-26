package transfertest_test

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/testutil/backuptest"
	"github.com/vilna-io/vks-signer/internal/testutil/transfertest"
)

// The draft the world makes of a restored try that every holder attested
// and every minimal quorum self-tested continues the account's certificate:
// it passes every check of vks-core's successor draft verification against
// the base.
func TestTheWorldDraftsATestedTry(t *testing.T) {
	t.Parallel()

	world := transfertest.NewWorld(t, backuptest.AnyTwo, transfertest.LayoutTwo)
	tested := world.Test(t, world.RestoreSeat(t, world.Parties[len(world.Parties)-1]))

	quorums, err := world.Current.AccessRule.MinimalQuorums()
	require.NoError(t, err)
	require.Len(t, tested.ActivationTests, len(quorums))
	require.Len(t, tested.KeyAttestations, len(world.Current.Participants))

	verified := artifacts.VerifySuccessorDraft(world.Account.Certificate, world.Draft(t, tested), transfertest.Chains())
	failure, failed := verified.FirstFailure()
	require.False(t, failed, "the draft fails %q: %s", failure.Name, failure.Detail)
	require.True(t, verified.OK())
}
