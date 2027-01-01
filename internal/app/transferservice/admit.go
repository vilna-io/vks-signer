package transferservice

import (
	"context"
	"errors"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// Transfers admits the runs of a change of access, stores what they produce,
// admits the self-tests of their shares and accepts the drafts of the
// certificates they lead to.
//
// Kind: worker-facing surface.
type Transfers struct {
	manager      Manager
	vaults       VaultLocker
	versions     Versions
	settings     Settings
	accounts     Accounts
	epochs       Epochs
	shares       Shares
	certificates Certificates
	counts       Counts
	runs         Runs
	transactions Transactions
	shareReader  ShareReader
	identity     Identity
	signer       Signer
	descriptors  Descriptors
	chains       chain.Set
	auditor      Auditor
	now          func() time.Time
}

// Params is New's argument. It is a struct because a dozen positional
// parameters of port types is a call nobody can read, and a transposed pair
// of them would compile.
type Params struct {
	Manager      Manager
	Vaults       VaultLocker
	Versions     Versions
	Settings     Settings
	Accounts     Accounts
	Epochs       Epochs
	Shares       Shares
	Certificates Certificates
	Counts       Counts
	Runs         Runs
	Transactions Transactions
	ShareReader  ShareReader
	Identity     Identity
	Signer       Signer
	Descriptors  Descriptors
	Chains       chain.Set
	Auditor      Auditor
	Now          func() time.Time
}

func New(params Params) *Transfers {
	return &Transfers{
		manager:      params.Manager,
		vaults:       params.Vaults,
		versions:     params.Versions,
		settings:     params.Settings,
		accounts:     params.Accounts,
		epochs:       params.Epochs,
		shares:       params.Shares,
		certificates: params.Certificates,
		counts:       params.Counts,
		runs:         params.Runs,
		transactions: params.Transactions,
		shareReader:  params.ShareReader,
		identity:     params.Identity,
		signer:       params.Signer,
		descriptors:  params.Descriptors,
		chains:       params.Chains,
		auditor:      params.Auditor,
		now:          params.Now,
	}
}

// errRoleChanged ends a unit whose judgement under the locks gave the node
// another role than the judgement it took the locks for: a new holder's
// admission needs the settings row, which the unit did not lock. Nothing is
// written; the frame stays due, and its next delivery is judged again.
var errRoleChanged = errors.New("the node's role in the change moved between the two judgements")

// AdmitChange judges a change frame and stores the run it admits.
//
// The frame is judged twice. First on one consistent read of everything the
// judgement needs, with no lock: a refusal answers from it and a repeat
// answers from its run, and neither writes anything, not a count either.
// Then, for a frame admitted, in one unit under the locks, in this order: the
// vault row of the manifest's version; the settings row, for a node new to
// the account, whose admission the account limit bounds; the account row,
// when the node holds one. It reads everything again and judges again, and
// that judgement is the answer. Only an admission under the locks writes, in
// this order: one run taken from the account's count (under the count row's
// own lock, taken before the run and share rows below, under the vault row
// that serialises the unit against the other units of the account); the
// account's live change run ended as replaced; the account's pending share erased,
// never an accepted or active one; for a new holder, its provisioning row of
// the account inserted, or moved onto this run; the epoch row of the run's
// key epoch preparing; the run itself, pending; and on the audit chain the
// replaced run's ceremony_failed, then the run's ceremony_started.
//
// The proofs of a spent key epoch the frame lists are verified only when a
// judgement asks for them, once every rule before the proof rule passed,
// with the identity keys the node's record of the manifest's version holds.
// A record whose keys the node cannot read is its own failure, returned as
// an error and never answered as a refusal.
//
// Replaced names the run the admission ended: the caller stops its native
// work once the unit committed. Inputs are what the stored run runs under:
// the manifest and T read back from its stored request, and the base and
// both versions as the judgement under the locks read them.
func (t *Transfers) AdmitChange(ctx context.Context, frame transfer.ChangeFrame) (transfer.Admitted, error) {
	var none transfer.Admitted

	self, err := t.identity.Metadata(ctx)
	if err != nil {
		return none, werr.Wrapf(err, "reading this signer's identity")
	}

	request := admission{frame: frame, requestHash: transfer.ChangeRequestHash(frame), now: t.now(), self: self}

	var first judged

	err = t.manager.DoConsistentRead(ctx, func(ctx context.Context) error {
		var judgeErr error
		first, judgeErr = t.judge(ctx, request)

		return judgeErr
	})
	if err != nil {
		return none, werr.Wrapf(err, "judging the change")
	}

	if !first.decision.Admitted() {
		return first.answer(), nil
	}

	var admitted transfer.Admitted

	err = t.manager.DoOutermost(ctx, func(ctx context.Context) error {
		var admitErr error
		admitted, admitErr = t.admitLocked(ctx, request, first)

		return admitErr
	})
	if err != nil {
		return none, werr.Wrapf(err, "admitting the change")
	}

	return admitted, nil
}

// admission is one frame being admitted: the frame, the hash of its request,
// the instant it is judged at and the node's own identity.
type admission struct {
	frame       transfer.ChangeFrame
	requestHash string
	now         time.Time
	self        domainsigner.Identity
}

// judged is one judgement of a frame: the decision, the input it was made
// on and the node's run under the frame's attempt id, if any.
type judged struct {
	decision transfer.ChangeDecision
	input    transfer.ChangeInput
	run      *account.Attempt
}

// answer is what a judgement that admits no new run comes to: the refusal,
// or the repeat with its run.
func (j judged) answer() transfer.Admitted {
	if j.decision.Outcome == transfer.OutcomeRepeat {
		return transfer.Admitted{Decision: j.decision, Run: j.run, Replaced: nil, Inputs: nil}
	}

	return transfer.Admitted{Decision: j.decision, Run: nil, Replaced: nil, Inputs: nil}
}

// judge reads what the judgement needs and judges the frame, verifying its
// proofs and judging again when the judgement asks for that.
func (t *Transfers) judge(ctx context.Context, request admission) (judged, error) {
	input, run, err := t.read(ctx, request)
	if err != nil {
		return judged{}, err
	}

	decision := transfer.JudgeChange(input)
	if decision.Outcome == transfer.OutcomeVerifyProofs {
		input.Proofs, err = verifyProofs(input, request.self)
		if err != nil {
			return judged{}, err
		}

		decision = transfer.JudgeChange(input)
	}

	return judged{decision: decision, input: input, run: run}, nil
}

// admitLocked is the admission's unit: the locks, the second judgement and,
// only for a run it admits, the writes.
func (t *Transfers) admitLocked(ctx context.Context, request admission, first judged) (transfer.Admitted, error) {
	var none transfer.Admitted

	newHolder, err := t.lock(ctx, request, first)
	if err != nil {
		return none, err
	}

	locked, err := t.judge(ctx, request)
	if err != nil {
		return none, err
	}

	if !locked.decision.Admitted() {
		return locked.answer(), nil
	}

	if (locked.decision.Role == transfer.RoleNew) != newHolder {
		return none, werr.Wrapf(errRoleChanged, "judged %s under the locks", locked.decision.Role)
	}

	return t.write(ctx, request, locked)
}

// lock takes the unit's locks in the node's order, and reports whether it
// took the settings row, which it does for a node new to the account.
func (t *Transfers) lock(ctx context.Context, request admission, first judged) (bool, error) {
	if first.input.Current == nil {
		return false, werr.Wrapf(errorz.BackendFailure, "a change admitted without the vault version it runs under")
	}

	_, found, err := t.vaults.GetLockByVaultID(ctx, first.input.Current.VaultID)
	if err != nil {
		return false, werr.Wrapf(err, "locking the vault of the change")
	}

	if !found {
		return false, werr.Wrapf(errorz.StorageFailure, "the vault of the change has no row")
	}

	newHolder := first.decision.Role == transfer.RoleNew
	if newHolder {
		_, _, err = t.settings.GetLockBySingleton(ctx)
		if err != nil {
			return false, werr.Wrapf(err, "locking the signer settings")
		}
	}

	_, _, err = t.accounts.GetLockByAccountID(ctx, request.frame.AccountID)
	if err != nil {
		return false, werr.Wrapf(err, "locking the account of the change")
	}

	return newHolder, nil
}

// write stores the run a judgement under the locks admitted, in the order
// AdmitChange states. A count at its limit, which the judgement under the
// locks read below it, refuses the frame as the judgement would have, and the
// unit has written nothing then.
func (t *Transfers) write(ctx context.Context, request admission, locked judged) (transfer.Admitted, error) {
	var none transfer.Admitted

	accountID := request.frame.AccountID

	// The count row is taken before the share rows are erased, the other way
	// round from the acceptance of a draft, and the two cannot deadlock: each
	// unit holds the vault row before it takes either.
	taken, err := t.counts.TakeRun(ctx, accountID, account.MaxRunsPerCount,
		request.now.Add(account.RunCountLifetime), request.now)
	if err != nil {
		return none, werr.Wrapf(err, "taking a run of the account's count")
	}

	if !taken {
		refusal := transfer.ChangeDecision{Outcome: transfer.OutcomeRefused, Role: "", Reason: transfer.ReasonRunLimit}

		return transfer.Admitted{Decision: refusal, Run: nil, Replaced: nil, Inputs: nil}, nil
	}

	replaced, err := t.clearAccount(ctx, accountID, request.now)
	if err != nil {
		return none, err
	}

	if locked.decision.Role == transfer.RoleNew {
		err = t.holdMovingAccount(ctx, request, locked.input)
		if err != nil {
			return none, err
		}
	}

	prepared, err := t.epochs.Prepare(ctx, accountID, int64(request.frame.KeyEpoch), request.now)
	if err != nil {
		return none, werr.Wrapf(err, "preparing the epoch of the run")
	}

	if !prepared {
		return none, werr.Wrapf(errorz.StorageFailure, "the epoch of the run is active or retired")
	}

	run, err := t.insertRun(ctx, request, replaced)
	if err != nil {
		return none, err
	}

	inputs, err := runInputs(run, locked.input)
	if err != nil {
		return none, err
	}

	return transfer.Admitted{Decision: locked.decision, Run: run, Replaced: replaced, Inputs: inputs}, nil
}

// runInputs are what the stored run runs under: the manifest and T as its
// stored request holds them, and the base and both versions as the
// judgement under the locks read them.
func runInputs(run *account.Attempt, input transfer.ChangeInput) (*transfer.RunInputs, error) {
	if input.Base == nil || input.BaseVersion == nil || input.Current == nil {
		return nil, werr.Wrapf(errorz.BackendFailure, "a run admitted without its base or its versions")
	}

	stored, err := transfer.DecodeChangeRequest(run.RequestBytes)
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading back the run's request")
	}

	manifest, err := artifacts.DecodeAccountManifest(stored.Manifest)
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading back the run's manifest")
	}

	return &transfer.RunInputs{
		Manifest:   manifest,
		Base:       input.Base,
		OldVersion: input.BaseVersion.Manifest,
		NewVersion: input.Current.Manifest,
		Quorum:     stored.Quorum,
	}, nil
}

// clearAccount makes room for a new run of the account: it ends the
// account's live change run as replaced, naming it, and erases the account's
// pending share, the one a run produced and the node has not accepted. An
// accepted or active share is never touched.
func (t *Transfers) clearAccount(ctx context.Context, accountID ids.AccountID, now time.Time) (*ids.AttemptID, error) {
	var replaced *ids.AttemptID

	ended, found, err := t.runs.EndLiveChange(ctx, accountID, now)
	if err != nil {
		return nil, werr.Wrapf(err, "ending the account's live change run")
	}

	if found {
		replaced = &ended
	}

	_, err = t.shares.DeletePending(ctx, accountID)
	if err != nil {
		return nil, werr.Wrapf(err, "erasing the account's pending share")
	}

	return replaced, nil
}

// holdMovingAccount writes a new holder's row of the account: inserted
// provisioning at the run's key epoch, or its provisioning row of an earlier
// run moved onto this one. The account row comes before the epoch row, whose
// reference to it is checked at once. A row in any other state is one no
// judgement admits a new holder beside: the node's own records disagree with
// themselves, and nothing is written.
func (t *Transfers) holdMovingAccount(ctx context.Context, request admission, input transfer.ChangeInput) error {
	moving, err := account.NewMoving(*request.frame.Decoded, input.Base, request.now)
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.BackendFailure, err), "building the row of the account being moved in")
	}

	held := input.Held
	if held == nil {
		inserted, insertErr := t.accounts.InsertMoving(ctx, moving)
		if insertErr != nil {
			return werr.Wrapf(insertErr, "inserting the account being moved in")
		}

		if !inserted {
			return werr.Wrapf(errorz.StorageFailure, "the account being moved in was stored meanwhile")
		}

		return nil
	}

	if held.State != account.StateProvisioning || held.KeyEpoch == 0 {
		return werr.Wrapf(errorz.StorageFailure, "a new holder holds the account %s at key epoch %d",
			held.State, held.KeyEpoch)
	}

	moving.CreatedAt = held.CreatedAt

	affected, err := t.accounts.MoveProvisioning(ctx, moving, held.KeyEpoch)
	if err != nil {
		return werr.Wrapf(err, "moving the account being moved in")
	}

	if affected != 1 {
		return werr.Wrapf(errorz.StorageFailure, "the provisioning row of the account moved meanwhile")
	}

	return nil
}

// insertRun stores the run, pending until its deadline, reads it back and
// records the admission (recordAdmission).
func (t *Transfers) insertRun(
	ctx context.Context, request admission, replaced *ids.AttemptID,
) (*account.Attempt, error) {
	run, err := account.NewAttempt(account.AttemptParams{
		AttemptID:    request.frame.AttemptID,
		AccountID:    request.frame.AccountID,
		KeyEpoch:     int64(request.frame.KeyEpoch),
		Kind:         account.AttemptKindChange,
		RequestBytes: transfer.ChangeRequest(request.frame),
		RequestHash:  request.requestHash,
		ExpiresAt:    time.UnixMilli(request.frame.DeadlineUnixMs).UTC(),
	}, request.now)
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.BackendFailure, err), "building the run")
	}

	inserted, err := t.runs.Insert(ctx, run)
	if err != nil {
		return nil, werr.Wrapf(err, "inserting the run")
	}

	if !inserted {
		// Another unit took the attempt id meanwhile, for a run of another
		// account: the frame's next delivery is judged on that run.
		return nil, werr.Wrapf(errorz.StorageFailure, "the run's attempt id was stored meanwhile")
	}

	stored, found, err := t.runs.GetByAttemptID(ctx, run.AttemptID)
	if err != nil {
		return nil, werr.Wrapf(err, "reading back the run")
	}

	if !found {
		return nil, werr.Wrapf(errorz.StorageFailure, "the run stored no row")
	}

	return stored, t.recordAdmission(ctx, stored, replaced, request.now)
}

// recordAdmission appends the admission's events to the audit chain, the
// last thing its unit writes: the run it replaced recorded ceremony_failed
// with the hash of that run's request, as every other end of a run is, and
// then the run itself recorded started as a key generation's attempt is at
// its adoption, with the hash of its request. Both are under the account.
func (t *Transfers) recordAdmission(
	ctx context.Context, run *account.Attempt, replaced *ids.AttemptID, now time.Time,
) error {
	subject := audit.AccountSubject(run.AccountID)

	if replaced != nil {
		ended, found, err := t.runs.GetByAttemptID(ctx, *replaced)
		if err != nil {
			return werr.Wrapf(err, "reading the replaced run")
		}

		if !found {
			return werr.Wrapf(errorz.StorageFailure, "the replaced run has no row")
		}

		_, err = t.auditor.Append(ctx, subject, audit.EventTypeCeremonyFailed, ended.RequestHash, now)
		if err != nil {
			return werr.Wrapf(err, "recording the replaced run")
		}
	}

	_, err := t.auditor.Append(ctx, subject, audit.EventTypeCeremonyStarted, run.RequestHash, run.CreatedAt)
	if err != nil {
		return werr.Wrapf(err, "recording the admitted run")
	}

	return nil
}

// suites are the suites this build runs.
func (t *Transfers) suites() []protocol.Suite {
	descriptors := t.descriptors.Descriptors()
	suites := make([]protocol.Suite, 0, len(descriptors))

	for _, descriptor := range descriptors {
		suites = append(suites, descriptor.Suite)
	}

	return suites
}

// decodeFinal is the certificate a final row stores, nil for a row that
// holds no final file. The file is one the node verified before it stored
// it, so one that does not decode is its own storage's failure.
func decodeFinal(row *account.CertificateRow) (*artifacts.AccountCertificate, error) {
	if row == nil || row.File == nil {
		return nil, nil //nolint:nilnil // a row without a final file holds no final certificate.
	}

	certificate, err := artifacts.DecodeAccountCertificateFile(row.File)
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding a stored final certificate")
	}

	return certificate, nil
}

// chainLink is the node's record of the version with this hash on its chain
// of the vault, nil for a hash off the chain.
func chainLink(memory vault.Memory, vaultHash string) *vault.Version {
	depth, onChain := memory.ChainIndex(vaultHash)
	if !onChain {
		return nil
	}

	link := memory.Chain[depth]

	return &link
}
