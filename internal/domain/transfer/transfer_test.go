package transfer_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/transfer"
)

// The reasons are the texts of log lines and error frames, and the roles,
// the recording outcomes and the switch outcomes are stored and compared by
// their text: each value is fixed, so a renamed constant cannot change what
// a peer or a stored row reads.
func TestTheTransferVocabularyIsFixed(t *testing.T) {
	t.Parallel()

	require.Equal(t, []transfer.Role{"kept", "new"}, transfer.RoleValues())
	require.Equal(t, []transfer.Recorded{"stored", "repeated", "refused", "not_yet"}, transfer.RecordedValues())
	require.Equal(t, []transfer.SwitchOutcome{"switched", "stored", "history", "not_yet", "refused"},
		transfer.SwitchOutcomeValues())
	require.Equal(t, []transfer.Reason{
		"expired", "account_mismatch", "manifest_invalid", "base_not_yet", "base_invalid",
		"restored_vault", "version_not_yet", "version_not_current", "no_seat",
		"version_not_later", "epoch_refused", "base_epoch_mismatch", "over_limit", "no_settings",
		"attempt_reused", "version_moved", "copy_changed", "own_seat_requested", "not_matched",
		"try_gone", "not_member", "inventory_too_soon", "inventory_too_large", "account_changed",
		"request_too_soon", "bundle_too_soon", "try_not_yet", "share_not_yet", "self_test_busy",
		"self_test_too_soon", "attempt_mismatch", "deadline_missing", "holder_mismatch",
		"no_restored_share", "base_moved", "challenge_invalid", "quorum_invalid", "quorum_used",
		"self_test_limit", "proof_invalid", "predecessor_not_yet", "certificate_conflict",
		"certificate_invalid", "share_mismatch", "share_attested", "no_key_attestation",
		"acceptance_limit",
	}, transfer.ReasonValues())
}
