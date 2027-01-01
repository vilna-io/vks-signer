package transferservice_test

import (
	"bytes"
	"context"
	"maps"
	"slices"
	"time"

	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/chain/evm"
	"github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/app/transferservice"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	domainsettings "github.com/vilna-io/vks-signer/internal/domain/settings"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
)

// testChains is the chain set the cases verify certificates through: the
// family the world's account names.
//
//nolint:exhaustive,gochecknoglobals // only the EVM family the world's account names, shared by every case.
var testChains = chain.Set{protocol.FamilyEVM: evm.Family{}}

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
	// epochs are the account's epoch rows, by key epoch.
	epochs map[int64]*account.Epoch
	// memories, when set, are the answers of successive reads of the
	// vault's memory in place of memory; the last one is answered again.
	memories   []vault.Memory
	memoriesAt int
	// events are the audit events appended, in order.
	events []recordedEvent
	// selfTestRefused makes the take of a self-test from the count fail.
	selfTestRefused bool
	// acceptanceRefused makes the take of an acceptance from the count fail.
	acceptanceRefused bool
	// signatures counts the acceptances the node signed.
	signatures int
	// onUnit, when set, runs as a read-write unit opens, before its first
	// lock: what another unit committed between the two judgements.
	onUnit func()
	// failUnit, when set, is the error the read-write unit ends with after
	// its body ran: a commit that fails, which leaves the certificate rows
	// as they were before the unit.
	failUnit error
	// signerKey is the node's identity key, which its stored statements are
	// signed with; statements counts them.
	signerKey  identity.PrivateKey
	statements int
	// liveChange is the account's live change run the switch locks, nil
	// when it has none.
	liveChange *account.Attempt
	// opened and openErr are what opening a share answers: opened, when
	// set, in place of the share's own public share.
	opened  []byte
	openErr error
}

// recordedEvent is one event the unit appended: its subject, type and
// payload hash.
type recordedEvent struct {
	subject     audit.Subject
	eventType   audit.EventType
	payloadHash string
}

// newStore is the node a of the world: a holder that stays, with its active
// share and its row of the account, under a limit with room to spare.
func newStore(scene world) *store {
	return &store{
		self:         identityOf(scene.a),
		signerKey:    scene.a.private,
		memory:       scene.memory,
		settings:     &domainsettings.Settings{MaxAccounts: 10},
		counted:      1,
		certificates: map[int64]*account.CertificateRow{0: scene.baseRow},
		shares:       map[int64]*account.Material{0: scene.activeShare()},
		runs:         map[ids.AttemptID]*account.Attempt{},
		epochs:       map[int64]*account.Epoch{},
	}
}

func (s *store) DoOutermost(ctx context.Context, fn func(ctx context.Context) error) error {
	s.log("unit")

	if s.onUnit != nil {
		s.onUnit()
	}

	before := maps.Clone(s.certificates)

	err := fn(ctx)
	if err == nil {
		err = s.failUnit
	}

	if err != nil {
		s.certificates = before
	}

	return err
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

func (s *store) LoadMemory(context.Context, ids.VaultID) (vault.Memory, error) {
	if len(s.memories) == 0 {
		return s.memory, nil
	}

	answer := s.memories[min(s.memoriesAt, len(s.memories)-1)]
	s.memoriesAt++

	return answer, nil
}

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

func (s *store) Switch(_ context.Context, value *account.Account, keyEpoch int64, state account.State) (int64, error) {
	s.log("Switch")

	if s.held == nil || s.held.KeyEpoch != keyEpoch || s.held.State != state {
		return 0, nil
	}

	s.held = value

	return 1, nil
}

func (s *store) RetireBelow(_ context.Context, _ ids.AccountID, keyEpoch int64, now time.Time) (int64, error) {
	s.log("RetireBelow")

	var retired int64

	for below, epoch := range s.epochs {
		if below < keyEpoch && epoch.State != account.EpochStateFailed && epoch.State != account.EpochStateQuarantined {
			moved := *epoch
			moved.State, moved.UpdatedAt = account.EpochStateRetired, now
			s.epochs[below] = &moved
			retired++
		}
	}

	return retired, nil
}

func (s *store) GetLockLiveChange(context.Context, ids.AccountID) (*account.Attempt, bool, error) {
	s.log("lock run")

	return s.liveChange, s.liveChange != nil, nil
}

func (s *store) FailOfOtherEpochs(context.Context, ids.AccountID, int64, string, time.Time) (int64, error) {
	s.log("FailOfOtherEpochs")

	return 0, nil
}

func (s *store) FailSigningOfOtherEpochs(context.Context, ids.AccountID, int64, string, time.Time) (int64, error) {
	s.log("FailSigningOfOtherEpochs")

	return 0, nil
}

// OwnPublicShare opens the share as the case sets it: its own public share,
// or opened, or the failure openErr.
func (s *store) OwnPublicShare(_ context.Context, material *account.Material) ([]byte, error) {
	s.log("open share")

	if s.openErr != nil {
		return nil, s.openErr
	}

	if s.opened != nil {
		return s.opened, nil
	}

	return material.OwnPublicShare, nil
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

func (s shareStore) GetLock(
	ctx context.Context,
	accountID ids.AccountID,
	keyEpoch int64,
) (*account.Material, bool, error) {
	s.log("lock share")

	return s.Get(ctx, accountID, keyEpoch)
}

func (s shareStore) SetState(
	_ context.Context, _ ids.AccountID, keyEpoch int64, state account.MaterialState, updatedAt time.Time,
) (int64, error) {
	s.log("SetState")

	share, found := s.shares[keyEpoch]
	if !found {
		return 0, nil
	}

	moved := share.Clone()
	moved.State, moved.UpdatedAt = state, updatedAt
	s.shares[keyEpoch] = moved

	return 1, nil
}

func (s shareStore) DeletePending(context.Context, ids.AccountID) (int64, error) {
	s.log("DeletePending")

	return 0, nil
}

func (s shareStore) DeleteBelow(_ context.Context, _ ids.AccountID, keyEpoch int64) (int64, error) {
	s.log("DeleteBelow")

	var erased int64

	for below := range s.shares {
		if below < keyEpoch {
			delete(s.shares, below)
			erased++
		}
	}

	return erased, nil
}

func (s shareStore) ListLock(context.Context, ids.AccountID) ([]*account.Material, error) {
	s.log("lock shares")

	shares := make([]*account.Material, 0, len(s.shares))
	for _, share := range s.shares {
		shares = append(shares, share)
	}

	return shares, nil
}

func (s shareStore) Insert(_ context.Context, value *account.Material) (bool, error) {
	s.log("insert share")

	if _, held := s.shares[value.KeyEpoch]; held {
		return false, nil
	}

	s.shares[value.KeyEpoch] = value

	return true, nil
}

func (s *store) GetLockByAccountIDAndKeyEpoch(
	_ context.Context, _ ids.AccountID, keyEpoch int64,
) (*account.Epoch, bool, error) {
	epoch, found := s.epochs[keyEpoch]

	return epoch, found, nil
}

func (s *store) UpdateState(_ context.Context, value *account.Epoch) (int64, error) {
	s.log("UpdateState")
	s.epochs[value.KeyEpoch] = value

	return 1, nil
}

func (s *store) GetLockByAttemptID(ctx context.Context, attemptID ids.AttemptID) (*account.Attempt, bool, error) {
	s.log("lock run")

	return s.GetByAttemptID(ctx, attemptID)
}

func (s *store) UpdateOutcome(_ context.Context, value *account.Attempt) (int64, error) {
	s.log("UpdateOutcome")
	s.runs[value.AttemptID] = value

	return 1, nil
}

func (s certificateStore) Get(
	_ context.Context, _ ids.AccountID, keyEpoch int64,
) (*account.CertificateRow, bool, error) {
	row, found := s.certificates[keyEpoch]

	return row, found, nil
}

func (s certificateStore) ByHash(_ context.Context, hash string) (*account.CertificateRow, bool, error) {
	for _, row := range s.certificates {
		if row.CertificateHash == hash {
			return row, true, nil
		}
	}

	return nil, false, nil
}

func (s certificateStore) PutAcceptance(_ context.Context, row *account.CertificateRow) (bool, error) {
	s.log("PutAcceptance")

	if _, held := s.certificates[row.KeyEpoch]; held {
		return false, nil
	}

	s.certificates[row.KeyEpoch] = row

	return true, nil
}

// PutFinal stores the row as the table does: a new row, or the file and the
// statement on the row of the same certificate that holds no file yet.
func (s certificateStore) PutFinal(_ context.Context, row *account.CertificateRow) (bool, error) {
	s.log("PutFinal")

	held, found := s.certificates[row.KeyEpoch]
	if !found {
		s.certificates[row.KeyEpoch] = row

		return true, nil
	}

	if held.File != nil || held.CertificateHash != row.CertificateHash || held.VaultID != row.VaultID {
		return false, nil
	}

	merged := *held
	merged.File, merged.Stored, merged.StoredAt = row.File, row.Stored, row.StoredAt
	s.certificates[row.KeyEpoch] = &merged

	return true, nil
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

func (s countStore) TakeSelfTest(context.Context, ids.AccountID, int32, time.Time, time.Time) (bool, error) {
	s.log("TakeSelfTest")

	return !s.selfTestRefused, nil
}

func (s countStore) TakeAcceptance(context.Context, ids.AccountID, int32, time.Time, time.Time) (bool, error) {
	s.log("TakeAcceptance")

	return !s.acceptanceRefused, nil
}

func (s *store) SelectOthersForKind(
	_ context.Context, accountID ids.AccountID, keyEpoch int64, kind account.AttemptKind, exclude ids.AttemptID,
) ([]*account.Attempt, error) {
	var runs []*account.Attempt

	for _, run := range s.runs {
		if run.AccountID == accountID && run.KeyEpoch == keyEpoch && run.Kind == kind && run.AttemptID != exclude {
			runs = append(runs, run)
		}
	}

	slices.SortFunc(runs, func(x, y *account.Attempt) int { return x.CreatedAt.Compare(y.CreatedAt) })

	return runs, nil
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

func (s *store) Append(
	_ context.Context, subject audit.Subject, eventType audit.EventType, payloadHash string, _ time.Time,
) (*audit.Event, error) {
	s.log("audit " + string(eventType))
	s.events = append(s.events, recordedEvent{subject: subject, eventType: eventType, payloadHash: payloadHash})

	return &audit.Event{}, nil
}

func (s *store) AppendIfAbsent(
	_ context.Context, subject audit.Subject, eventType audit.EventType, payloadHash string, _ time.Time,
) (*audit.Event, error) {
	s.log("audit once " + string(eventType))
	s.events = append(s.events, recordedEvent{subject: subject, eventType: eventType, payloadHash: payloadHash})

	return &audit.Event{}, nil
}

func (s *store) Metadata(context.Context) (domainsigner.Identity, error) { return s.self, nil }

// SignCertificateAcceptance signs with a signature of its own per call, so
// two signatures over one body differ.
func (s *store) SignCertificateAcceptance(
	context.Context, domainsigner.CertificateAcceptanceCanonical,
) ([]byte, error) {
	s.log("sign")
	s.signatures++

	return bytes.Repeat([]byte{byte(s.signatures)}, 64), nil
}

// SignCertificateStored signs the statement with the node's identity key,
// as the custodian does, under the node's own signer id.
func (s *store) SignCertificateStored(
	_ context.Context, value artifacts.CertificateStored,
) (artifact.Signed, error) {
	s.log("sign stored")
	s.statements++

	value.SignerID = s.self.SignerID.UUID()

	signed, err := artifacts.NewCertificateStored(s.signerKey, value)
	if err != nil {
		return artifact.Signed{}, err
	}

	return artifact.Signed{Canonical: signed.Canonical(), IdentitySignature: signed.IdentitySignature}, nil
}

func (*store) Descriptors() []mpc.Descriptor {
	return []mpc.Descriptor{{Suite: protocol.SuiteCBMPCEcdsaMPACv1}}
}

func (s *store) service() *transferservice.Transfers {
	return transferservice.New(transferservice.Params{
		Manager: s, Vaults: s, Versions: s, Settings: s, Accounts: s, Epochs: s, Shares: shareStore{s},
		Certificates: certificateStore{s}, Counts: countStore{s}, Runs: s, Transactions: s, ShareReader: s,
		Identity: s, Signer: s, Descriptors: s, Chains: testChains, Auditor: s,
		Now: func() time.Time { return time.Now().UTC() },
	})
}

func (s *store) log(call string) { s.calls = append(s.calls, call) }

// writes are the calls of the log that write.
func (s *store) writes() []string {
	return slices.DeleteFunc(slices.Clone(s.calls), func(call string) bool {
		return !slices.Contains([]string{
			"TakeRun", "EndLiveChange", "DeletePending", "InsertMoving", "MoveProvisioning", "Prepare", "Insert",
			"TakeSelfTest", "TakeAcceptance", "PutAcceptance", "SetState", "PutFinal",
		}, call)
	})
}

// locks are the calls of the log that lock.
func (s *store) locks() []string {
	return slices.DeleteFunc(slices.Clone(s.calls), func(call string) bool {
		return !slices.Contains(
			[]string{"lock vault", "lock settings", "lock account", "lock run", "lock shares", "lock share"},
			call,
		)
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
