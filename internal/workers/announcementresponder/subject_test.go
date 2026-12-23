//nolint:testpackage // exercises the unexported manifestSubject of a stored attempt.
package announcementresponder

import (
	"context"
	"testing"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
)

// What a refusal about an account manifest is EVIDENCE about, over every
// combination of what this signer actually holds.
//
// The nil arms are the point. The ingress refuses an announcement whose vault
// this signer does not hold, so nothing reaches manifestSubject with a nil
// vault today — but the version that dereferenced it turned one crafted frame
// into a SIGSEGV on the control strand, which has no recovery, and the process
// died. This test is what keeps the second door shut when someone moves the
// first one.
func TestTheSubjectOfARefusalNamesOnlyWhatThisSignerHolds(t *testing.T) {
	t.Parallel()

	accountID := uuid.MustParse("01993c3c-0000-7000-8000-0000000000e1")
	vaultID := ids.VaultID(uuid.MustParse("01993c3c-0000-7000-8000-0000000000e2"))

	// Only the fields manifestSubject reads: the manifest's account id, the
	// vault's own id, and the presence of an account row.
	manifest := &artifacts.AccountManifest{AccountID: accountID}
	held := &vault.Version{VaultID: vaultID}
	stored := &account.Account{AccountID: ids.AccountID(accountID)}

	cases := map[string]struct {
		accepted *vault.Version
		existing *account.Account
		want     func() (*ids.VaultID, *ids.AccountID)
	}{
		"neither the vault nor the account": {
			accepted: nil, existing: nil,
			want: func() (*ids.VaultID, *ids.AccountID) { return nil, nil },
		},
		"the account alone": {
			accepted: nil, existing: stored,
			want: func() (*ids.VaultID, *ids.AccountID) {
				id := ids.AccountID(accountID)

				return nil, &id
			},
		},
		"the vault alone": {
			accepted: held, existing: nil,
			want: func() (*ids.VaultID, *ids.AccountID) { return &vaultID, nil },
		},
		"both": {
			accepted: held, existing: stored,
			want: func() (*ids.VaultID, *ids.AccountID) {
				id := ids.AccountID(accountID)

				return &vaultID, &id
			},
		},
	}

	for name, testCase := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			worker := New(Dependencies{Accounts: heldAccount{value: testCase.existing}})

			subject, err := worker.manifestSubject(t.Context(), testCase.accepted, manifest)
			require.NoError(t, err)

			wantVault, wantAccount := testCase.want()
			require.Equal(t, null.FromPtr(wantVault), subject.VaultID)
			require.Equal(t, null.FromPtr(wantAccount), subject.AccountID)
		})
	}
}

// heldAccount is the account projection as this test needs it: present or
// absent, and nothing else.
type heldAccount struct{ value *account.Account }

func (h heldAccount) Account(context.Context, ids.AccountID) (*account.Account, bool, error) {
	return h.value, h.value != nil, nil
}
