package transferservice_test

import (
	"context"
	"slices"
	"time"

	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/app/transferservice"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	domainsettings "github.com/vilna-io/vks-signer/internal/domain/settings"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
)

// store is a hand-written stand-in for every port of the admission: the
// node's records as the case sets them, and the log of the locks it took and
// the writes it made, in order.
type store struct {
	self         domainsigner.Identity
	memory       vault.Memory
	settings     *domainsettings.Settings
	held         *account.Account
	counted      int64
	certificates map[int64]*account.CertificateRow
	greatest     *uint64
	shares       map[int64]*account.Material
	runs         map[ids.AttemptID]*account.Attempt
	// counts are the answers of successive reads of the account's counts;
	// the last one is answered again.
	counts   []account.Counts
	refused  bool
	liveRun  *ids.AttemptID
	calls    []string
	countsAt int
}

// newStore is the node a of the world: a holder that stays, with its active
// share and its row of the account, under a limit with room to spare.
func newStore(scene world) *store {
	return &store{
		self:         identityOf(scene.a),
		memory:       scene.memory,
		settings:     &domainsettings.Settings{MaxAccounts: 10},
		counted:      1,
		certificates: map[int64]*account.CertificateRow{0: scene.baseRow},
		shares:       map[int64]*account.Material{0: scene.activeShare()},
		runs:         map[ids.AttemptID]*account.Attempt{},
	}
}

func (s *store) DoOutermost(ctx context.Context, fn func(ctx context.Context) error) error {
	s.log("unit")

	return fn(ctx)
}

func (s *store) DoConsistentRead(ctx context.Context, fn func(ctx context.Context) error) error {
	s.log("read")

	return fn(ctx)
}

func (s *store) GetLockByVaultID(context.Context, ids.VaultID) (*vault.Vault, bool, error) {
	s.log("lock vault")

	return s.memory.Vault, s.memory.Vault != nil, nil
}

func (s *store) VersionByHash(_ context.Context, vaultHash string) (vault.Version, bool, error) {
	for _, version := range s.memory.Chain {
		if version.VaultHash == vaultHash {
			return version, true, nil
		}
	}

	return vault.Version{}, false, nil
}

func (s *store) LoadMemory(context.Context, ids.VaultID) (vault.Memory, error) { return s.memory, nil }

func (s *store) Get(context.Context) (*domainsettings.Settings, bool, error) {
	return s.settings, s.settings != nil, nil
}

func (s *store) GetLockBySingleton(ctx context.Context) (*domainsettings.Settings, bool, error) {
	s.log("lock settings")

	return s.Get(ctx)
}

func (s *store) GetByAccountID(context.Context, ids.AccountID) (*account.Account, bool, error) {
	return s.held, s.held != nil, nil
}

func (s *store) GetLockByAccountID(ctx context.Context, accountID ids.AccountID) (*account.Account, bool, error) {
	s.log("lock account")

	return s.GetByAccountID(ctx, accountID)
}

func (s *store) CountNonterminal(context.Context) (int64, error) { return s.counted, nil }

func (s *store) InsertMoving(_ context.Context, value *account.Account) (bool, error) {
	s.log("InsertMoving")
	s.held = value

	return true, nil
}

func (s *store) MoveProvisioning(_ context.Context, value *account.Account, _ int64) (int64, error) {
	s.log("MoveProvisioning")
	s.held = value

	return 1, nil
}

func (s *store) Prepare(context.Context, ids.AccountID, int64, time.Time) (bool, error) {
	s.log("Prepare")

	return true, nil
}

// shareStore, certificateStore and countStore are the store as the ports
// whose reads share one name.
type (
	shareStore       struct{ *store }
	certificateStore struct{ *store }
	countStore       struct{ *store }
)

func (s shareStore) Get(_ context.Context, _ ids.AccountID, keyEpoch int64) (*account.Material, bool, error) {
	share, found := s.shares[keyEpoch]

	return share, found, nil
}

func (s shareStore) DeletePending(context.Context, ids.AccountID) (int64, error) {
	s.log("DeletePending")

	return 0, nil
}

func (s certificateStore) Get(
	_ context.Context, _ ids.AccountID, keyEpoch int64,
) (*account.CertificateRow, bool, error) {
	row, found := s.certificates[keyEpoch]

	return row, found, nil
}

func (s certificateStore) LatestFinal(context.Context, ids.AccountID) (*account.CertificateRow, bool, error) {
	var latest *account.CertificateRow

	for _, row := range s.certificates {
		if row.File != nil && (latest == nil || row.KeyEpoch > latest.KeyEpoch) {
			latest = row
		}
	}

	return latest, latest != nil, nil
}

func (s certificateStore) GreatestAccepted(context.Context, ids.AccountID) (uint64, bool, error) {
	if s.greatest == nil {
		return 0, false, nil
	}

	return *s.greatest, true, nil
}

func (s countStore) Get(context.Context, ids.AccountID, time.Time) (account.Counts, error) {
	return s.nextCounts(), nil
}

func (s countStore) TakeRun(context.Context, ids.AccountID, int32, time.Time, time.Time) (bool, error) {
	s.log("TakeRun")

	return !s.refused, nil
}

func (s *store) GetByAttemptID(_ context.Context, attemptID ids.AttemptID) (*account.Attempt, bool, error) {
	run, found := s.runs[attemptID]

	return run, found, nil
}

func (s *store) EndLiveChange(context.Context, ids.AccountID, time.Time) (ids.AttemptID, bool, error) {
	s.log("EndLiveChange")

	if s.liveRun == nil {
		return ids.AttemptID{}, false, nil
	}

	return *s.liveRun, true, nil
}

func (s *store) Insert(_ context.Context, value *account.Attempt) (bool, error) {
	s.log("Insert")
	s.runs[value.AttemptID] = value

	return true, nil
}

func (s *store) Metadata(context.Context) (domainsigner.Identity, error) { return s.self, nil }

func (*store) Descriptors() []mpc.Descriptor {
	return []mpc.Descriptor{{Suite: protocol.SuiteCBMPCEcdsaMPACv1}}
}

func (s *store) service() *transferservice.Transfers {
	return transferservice.New(transferservice.Params{
		Manager: s, Vaults: s, Versions: s, Settings: s, Accounts: s, Epochs: s, Shares: shareStore{s},
		Certificates: certificateStore{s}, Counts: countStore{s}, Runs: s, Identity: s, Descriptors: s,
		Now: func() time.Time { return time.Now().UTC() },
	})
}

func (s *store) log(call string) { s.calls = append(s.calls, call) }

// writes are the calls of the log that write.
func (s *store) writes() []string {
	return slices.DeleteFunc(slices.Clone(s.calls), func(call string) bool {
		return !slices.Contains([]string{
			"TakeRun", "EndLiveChange", "DeletePending", "InsertMoving", "MoveProvisioning", "Prepare", "Insert",
		}, call)
	})
}

// locks are the calls of the log that lock.
func (s *store) locks() []string {
	return slices.DeleteFunc(slices.Clone(s.calls), func(call string) bool {
		return !slices.Contains([]string{"lock vault", "lock settings", "lock account"}, call)
	})
}

// nextCounts answers one read of the account's counts.
func (s *store) nextCounts() account.Counts {
	if len(s.counts) == 0 {
		return account.Counts{Runs: 0, SelfTests: 0, Acceptances: 0}
	}

	answer := s.counts[min(s.countsAt, len(s.counts)-1)]
	s.countsAt++

	return answer
}
