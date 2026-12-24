package transferservice

import (
	"context"
	"errors"
	"time"

	"github.com/gokern/null"
	"github.com/gokern/werr/v2"
	"github.com/rs/zerolog/log"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	domainsettings "github.com/vilna-io/vks-signer/internal/domain/settings"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// Transfers admits the tries of transfers of existing accounts to a later
// version of their vault: a try of the node's own for one account and key
// epoch, without key generation, for an account it holds and for one it
// holds only the history of.
//
// Kind: worker-facing surface.
type Transfers struct {
	manager      Manager
	vaults       VaultLocker
	versions     Versions
	accounts     AccountReader
	certificates Certificates
	histories    HistoryStore
	recorder     *Histories
	tries        TryStore
	settings     Settings
	auditor      Auditor
	signer       Signer
	now          func() time.Time
}

// TransfersParams is NewTransfers' argument.
type TransfersParams struct {
	Manager      Manager
	Vaults       VaultLocker
	Versions     Versions
	Accounts     AccountReader
	Certificates Certificates
	Histories    HistoryStore
	// Recorder keeps the certificate a request carries as the history of an
	// account the node holds no state of, when that is the try's base.
	Recorder *Histories
	Tries    TryStore
	Settings Settings
	Auditor  Auditor
	Signer   Signer
	Now      func() time.Time
}

// NewTransfers composes Transfers. Every dependency is required.
func NewTransfers(p TransfersParams) (*Transfers, error) {
	for _, dependency := range []struct {
		missing bool
		what    string
	}{
		{p.Manager == nil, "the transaction manager"},
		{p.Vaults == nil, "the vault locker"},
		{p.Versions == nil, "the vault memory"},
		{p.Accounts == nil, "the account reader"},
		{p.Certificates == nil, "the certificate reader"},
		{p.Histories == nil, "the history store"},
		{p.Recorder == nil, "the history recorder"},
		{p.Tries == nil, "the try store"},
		{p.Settings == nil, "the settings"},
		{p.Auditor == nil, "the audit chain"},
		{p.Signer == nil, "the identity signer"},
		{p.Now == nil, "the clock"},
	} {
		if dependency.missing {
			return nil, werr.Wrapf(errorz.BackendFailure, "%s is required", dependency.what)
		}
	}

	return &Transfers{
		manager: p.Manager, vaults: p.Vaults, versions: p.Versions, accounts: p.Accounts,
		certificates: p.Certificates, histories: p.Histories, recorder: p.Recorder, tries: p.Tries,
		settings: p.Settings, auditor: p.Auditor, signer: p.Signer, now: p.Now,
	}, nil
}

// Admission is one frame that asks the node to admit a try: the account and
// attempt the frame names and the manifest it carries. BaseKeyEpoch is set on
// the manifest door only, and Certificate, the certificate a request carries,
// on the request door only.
type Admission struct {
	AccountID    ids.AccountID
	AttemptID    ids.AttemptID
	Manifest     []byte
	BaseKeyEpoch null.Null[uint64]
	Certificate  *pairing.CertificateFrame
}

// admitted is what admitting a frame came to. Exactly one of try, signed,
// silent and refusal is set: the try the node stores, a refusal of the
// target version or of the node's seat in it that the request door answers
// signed, a reason the frame gets no answer, or the refusal answered with an
// error frame. target, base, held and memory are what the judgement read.
type admitted struct {
	try     *transfer.Try
	signed  artifacts.RestoreRefusal
	silent  transfer.Reason
	refusal *transfer.Refusal
	target  vault.Version
	base    *artifacts.AccountCertificate
	held    *account.Account
	memory  vault.Memory
}

func refused(reason transfer.Reason) admitted {
	var result admitted
	result.refusal = &transfer.Refusal{Expired: reason == transfer.ReasonExpired, Reason: reason}

	return result
}

func silenced(reason transfer.Reason) admitted {
	var result admitted
	result.silent = reason

	return result
}

func signedRefusal(refusal artifacts.RestoreRefusal, target vault.Version) admitted {
	var result admitted
	result.signed, result.target = refusal, target

	return result
}

// AdmitManifest admits the try an account manifest above key epoch zero
// asks for. The outcome has nothing set for an admitted try, which the node
// answers with no frame, and Silent set when the node cannot judge the
// manifest yet; every other case is a Refusal. The manifest door answers the
// refusals the request door signs with the error frame.
func (t *Transfers) AdmitManifest(ctx context.Context, a Admission) (transfer.Outcome, error) {
	result, err := t.admit(ctx, a)
	if err != nil {
		return transfer.Outcome{}, err
	}

	var outcome transfer.Outcome

	switch {
	case result.refusal != nil:
		outcome.Refusal = result.refusal
	case result.signed == artifacts.RestoreRefusalNoSeat:
		outcome.Refusal = &transfer.Refusal{Expired: false, Reason: transfer.ReasonNoSeat}
	case result.signed != "":
		outcome.Refusal = &transfer.Refusal{Expired: false, Reason: transfer.ReasonVersionNotCurrent}
	default:
		outcome.Silent = result.silent
	}

	return outcome, nil
}

// admit judges a and stores the try it asks for, for both doors, in this
// order: the manifest; the base the try starts from; the vault and the
// account the base names; the target version; the node's seat in it; that
// the target is later than the base; the key epoch; on the manifest door the
// base key epoch the manifest names; the account limit; and the node's role.
//
// Everything is judged first in one consistent read. Only a try that passed
// opens the storing unit, which takes the vault row, the settings row when
// the node holds no account row, and the try row, in that order, and judges
// again on what it reads under them. A try refused at the account limit is
// recorded on the audit chain once per account, target version and key
// epoch, after the refused unit ended.
func (t *Transfers) admit(ctx context.Context, a Admission) (admitted, error) {
	manifest, err := artifacts.DecodeAccountManifest(a.Manifest)
	if err != nil {
		//nolint:nilerr // the hub's manifest is refused, which is no failure of the node.
		return refused(transfer.ReasonManifestInvalid), nil
	}

	self, err := t.signer.Metadata(ctx)
	if err != nil {
		return admitted{}, werr.Wrapf(err, "reading the node's identity")
	}

	first, err := t.firstLook(ctx, a, *manifest, self.SignerID)
	if err != nil || first.try == nil {
		return first, err
	}

	result, err := t.store(ctx, a, *manifest, self.SignerID, first)
	if err != nil {
		return admitted{}, err
	}

	if result.refusal != nil && result.refusal.Reason == transfer.ReasonOverLimit {
		t.recordLimitRefusal(ctx, *first.try)
	}

	return result, nil
}

// firstLook is the first judgement. On the request door, a request for an
// account the node holds no base of keeps the certificate it carries as the
// account's history, and is judged again on it: a certificate refused is an
// error frame, and one the node cannot judge yet leaves the request silent.
func (t *Transfers) firstLook(
	ctx context.Context, a Admission, manifest artifacts.AccountManifest, self ids.SignerID,
) (admitted, error) {
	first, err := t.look(ctx, a, manifest, self)
	if err != nil || first.silent != transfer.ReasonBaseNotYet || a.Certificate == nil {
		return first, err
	}

	recorded, err := t.recorder.Record(ctx, a.AccountID, *a.Certificate)
	if err != nil {
		return admitted{}, werr.Wrapf(err, "keeping the request's certificate as history")
	}

	switch recorded {
	case transfer.RecordedRefused:
		return refused(transfer.ReasonBaseInvalid), nil
	case transfer.RecordedNotYet:
		return silenced(transfer.ReasonBaseNotYet), nil
	case transfer.RecordedStored, transfer.RecordedRepeated, transfer.RecordedHeld:
		return t.look(ctx, a, manifest, self)
	default:
		return admitted{}, werr.Wrapf(errorz.BackendFailure, "keeping a certificate came to %q", recorded)
	}
}

// look judges a in one consistent read.
func (t *Transfers) look(
	ctx context.Context, a Admission, manifest artifacts.AccountManifest, self ids.SignerID,
) (admitted, error) {
	var result admitted

	err := t.manager.DoConsistentRead(ctx, func(ctx context.Context) error {
		held, err := t.heldAccount(ctx, a.AccountID)
		if err != nil {
			return err
		}

		result, err = t.judge(ctx, a, manifest, self, held, t.versions.LoadMemory)

		return err
	})
	if err != nil {
		return admitted{}, werr.Wrapf(err, "judging the transfer")
	}

	return result, nil
}

// heldAccount is the node's account row of accountID; nil when it holds none.
func (t *Transfers) heldAccount(ctx context.Context, accountID ids.AccountID) (*account.Account, error) {
	held, found, err := t.accounts.GetByAccountID(ctx, accountID)
	if err != nil {
		return nil, werr.Wrapf(err, "reading the account")
	}

	if !found {
		held = nil
	}

	return held, nil
}

// grounds are what a try stands on: the version the node stores under the
// manifest's hash, nil when it stores none; the base certificate; and the
// node's memory of the base's vault.
type grounds struct {
	target *vault.Version
	base   *artifacts.AccountCertificate
	memory vault.Memory
}

// judge is every check of a try but the account limit, on what the open
// unit or read gives: held is the node's account row, nil when it holds
// none, and memoryOf reads the node's memory of the base's vault.
func (t *Transfers) judge(
	ctx context.Context,
	a Admission,
	manifest artifacts.AccountManifest,
	self ids.SignerID,
	held *account.Account,
	memoryOf func(ctx context.Context, vaultID ids.VaultID) (vault.Memory, error),
) (admitted, error) {
	found, decided, err := t.ground(ctx, a, manifest, held, memoryOf)
	if err != nil {
		return admitted{}, err
	}

	if decided != nil {
		return *decided, nil
	}

	return t.judgeTarget(ctx, a, manifest, self, held, found)
}

// ground judges the manifest, the base and the account the base names. It
// answers what decides the frame when one of them does.
func (t *Transfers) ground(
	ctx context.Context,
	a Admission,
	manifest artifacts.AccountManifest,
	held *account.Account,
	memoryOf func(ctx context.Context, vaultID ids.VaultID) (vault.Memory, error),
) (grounds, *admitted, error) {
	var found grounds

	target, stored, err := t.versions.VersionByHash(ctx, manifest.VaultHash)
	if err != nil {
		return found, nil, werr.Wrapf(err, "reading the target version")
	}

	if stored {
		found.target = &target
	}

	if reason := t.checkManifest(manifest, found.target); reason != "" {
		return decidedBy(found, refused(reason))
	}

	base, reason, err := t.base(ctx, a.AccountID, held)
	if err != nil {
		return found, nil, err
	}

	if reason != "" {
		return decidedBy(found, refusedOrSilent(reason))
	}

	memory, err := memoryOf(ctx, ids.VaultID(base.VaultManifest.VaultID))
	if err != nil {
		return found, nil, werr.Wrapf(err, "reading the base's vault")
	}

	if memory.Vault == nil {
		// Every base names a vault the node holds a row of: the account row
		// and the history row both reference it.
		return found, nil, werr.Wrapf(errorz.StorageFailure, "the node holds no row of the base's vault")
	}

	if changed := checkAccount(memory, manifest, base, found.target); changed != "" {
		return decidedBy(found, refused(changed))
	}

	found.base, found.memory = base, memory

	return found, nil, nil
}

func decidedBy(found grounds, result admitted) (grounds, *admitted, error) {
	return found, &result, nil
}

// refusedOrSilent is the answer to a base that cannot be judged or used:
// silent while the node holds no base yet, an error frame otherwise.
func refusedOrSilent(reason transfer.Reason) admitted {
	if reason == transfer.ReasonBaseNotYet {
		return silenced(reason)
	}

	return refused(reason)
}

// judgeTarget judges the target version, the node's seat in it, the
// epochs, and the node's role, on the grounds the try stands on.
func (t *Transfers) judgeTarget(
	ctx context.Context,
	a Admission,
	manifest artifacts.AccountManifest,
	self ids.SignerID,
	held *account.Account,
	found grounds,
) (admitted, error) {
	current, silent, signed := standing(found.memory, manifest.VaultHash, self)
	if silent != "" {
		return silenced(silent), nil
	}

	if signed != "" {
		var target vault.Version
		if found.target != nil {
			target = *found.target
		}

		return signedRefusal(signed, target), nil
	}

	reason, err := t.checkEpochs(ctx, a, manifest, found.base, held, found.memory)
	if err != nil {
		return admitted{}, err
	}

	if reason != "" {
		return refused(reason), nil
	}

	try := t.tryOf(a, manifest, found.base, current, self)

	var result admitted
	result.try, result.target, result.base, result.held, result.memory = &try, current, found.base, held, found.memory

	return result, nil
}

// checkManifest validates the manifest against target, the version the node
// stores under its hash, or without it when it stores none: that case is
// judged silent once the base is found.
func (t *Transfers) checkManifest(manifest artifacts.AccountManifest, target *vault.Version) transfer.Reason {
	var err error
	if target != nil {
		err = artifact.CheckTransferManifest(manifest, target.Manifest, t.now())
	} else {
		err = artifact.CheckTransferManifestShape(manifest, t.now())
	}

	switch {
	case err == nil:
		return ""
	case errors.Is(err, artifact.ErrManifestExpired):
		return transfer.ReasonExpired
	default:
		return transfer.ReasonManifestInvalid
	}
}

// base is the final certificate the try starts from: the active certificate
// of an account the node holds, or the history row of the greatest key epoch
// of one it holds no row of. base_not_yet when it holds neither, and
// base_state_invalid for an account row that is not active.
func (t *Transfers) base(
	ctx context.Context, accountID ids.AccountID, held *account.Account,
) (*artifacts.AccountCertificate, transfer.Reason, error) {
	if held != nil {
		if held.State != account.StateActive {
			return nil, transfer.ReasonBaseStateInvalid, nil
		}

		certificate, err := t.activeCertificate(ctx, held)

		return certificate, "", err
	}

	history, found, err := t.histories.Greatest(ctx, accountID)
	if err != nil {
		return nil, "", werr.Wrapf(err, "reading the account history")
	}

	if !found {
		return nil, transfer.ReasonBaseNotYet, nil
	}

	certificate, err := artifacts.DecodeAccountCertificateFile(history.File)
	if err != nil || certificate.Hash() != history.CertificateHash {
		return nil, "", werr.Wrapf(errorz.StorageFailure, "the stored account history is not the certificate it names")
	}

	return certificate, "", nil
}

// activeCertificate is the active certificate of an account the node holds.
func (t *Transfers) activeCertificate(
	ctx context.Context, held *account.Account,
) (*artifacts.AccountCertificate, error) {
	activeHash, active := held.ActiveCertificateHash.Get()
	if !active {
		return nil, werr.Wrapf(errorz.StorageFailure, "an active account has no active certificate")
	}

	stored, found, err := t.certificates.GetByAccountIDAndKeyEpoch(ctx, held.AccountID, held.KeyEpoch)
	if err != nil {
		return nil, werr.Wrapf(err, "reading the account certificate")
	}

	if !found {
		return nil, werr.Wrapf(errorz.StorageFailure, "the account's active certificate is not stored")
	}

	certificate, err := artifacts.DecodeAccountCertificate(stored.CertificateBytes)
	if err != nil || certificate.Hash() != account.PrefixedHash(activeHash) {
		return nil, werr.Wrapf(errorz.StorageFailure, "the stored certificate is not the account's active one")
	}

	return certificate, nil
}

// checkAccount refuses a vault marked restored from a backup, a manifest
// that changes the base's account -- its id, its address format or any of
// its protocol -- and a target, the version the node stores under the
// manifest's hash, of another vault than the base's.
func checkAccount(
	memory vault.Memory,
	manifest artifacts.AccountManifest,
	base *artifacts.AccountCertificate,
	target *vault.Version,
) transfer.Reason {
	if memory.Vault.RestoredFromBackup {
		return transfer.ReasonRestoredVault
	}

	kept := base.AccountManifest
	if manifest.AccountID != kept.AccountID || manifest.AddressFormat != kept.AddressFormat ||
		manifest.Protocol != kept.Protocol {
		return transfer.ReasonAccountChanged
	}

	if target != nil && target.VaultID != ids.VaultID(base.VaultManifest.VaultID) {
		return transfer.ReasonManifestInvalid
	}

	return ""
}

// standing judges the target version on the node's memory of the vault, and
// is the node's current final version when that is the target and the node
// holds a seat in it. A target the node cannot judge yet is silent; one it
// left or can no longer take, and one it holds no seat in, are the refusals
// the request door signs.
func standing(
	memory vault.Memory, targetHash string, self ids.SignerID,
) (vault.Version, transfer.Reason, artifacts.RestoreRefusal) {
	var none vault.Version

	state := memory.TargetState(targetHash)
	if state == vault.TargetStateNotYet {
		return none, transfer.ReasonVersionNotYet, ""
	}

	if state != vault.TargetStateCurrent {
		return none, "", artifacts.RestoreRefusalVersionNotCurrent
	}

	current, _ := memory.CurrentFinal()

	if memory.Vault.Membership != vault.MembershipMember {
		return none, "", artifacts.RestoreRefusalNoSeat
	}

	if _, seated := current.Manifest.SeatOf(self.UUID()); !seated {
		return none, "", artifacts.RestoreRefusalNoSeat
	}

	return current, "", ""
}

// checkEpochs refuses a target that is not later on the node's chain than
// the base, a key epoch outside the epochs the node admits above the base
// and its mark, and, on the manifest door, a base key epoch other than the
// base's.
func (t *Transfers) checkEpochs(
	ctx context.Context,
	a Admission,
	manifest artifacts.AccountManifest,
	base *artifacts.AccountCertificate,
	held *account.Account,
	memory vault.Memory,
) (transfer.Reason, error) {
	targetDepth, _ := memory.ChainIndex(manifest.VaultHash)

	baseDepth, onChain := memory.ChainIndex(base.VaultHash)
	if !onChain || targetDepth <= baseDepth {
		return transfer.ReasonVersionNotLater, nil
	}

	mark, err := t.mark(ctx, held)
	if err != nil {
		return "", err
	}

	err = account.CheckTransferEpoch(manifest.KeyEpoch, base.KeyEpoch, mark)
	if errors.Is(err, account.ErrTransferEpochRefused) {
		return transfer.ReasonEpochRefused, nil
	}

	if err != nil {
		return "", werr.Wrapf(err, "judging the key epoch")
	}

	if stated, named := a.BaseKeyEpoch.Get(); named && stated != base.KeyEpoch {
		return transfer.ReasonBaseEpochMismatch, nil
	}

	return "", nil
}

// mark is the node's mark of an account it holds; absent for one it holds
// no row of.
func (t *Transfers) mark(ctx context.Context, held *account.Account) (null.Null[uint64], error) {
	if held == nil {
		return null.Null[uint64]{}, nil
	}

	epochs, err := t.certificates.AcceptedKeyEpochs(ctx, held.AccountID)
	if err != nil {
		return null.Null[uint64]{}, werr.Wrapf(err, "reading the account's accepted epochs")
	}

	mark, err := account.MarkOf(epochs)
	if err != nil {
		return null.Null[uint64]{}, werr.Wrapf(err, "reading the account's mark")
	}

	return mark, nil
}

// tryOf is the try the judgement admits. The node keeps its seat's share
// when it holds that seat in the base's version too, and restores it as the
// seat's new holder otherwise.
func (t *Transfers) tryOf(
	a Admission,
	manifest artifacts.AccountManifest,
	base *artifacts.AccountCertificate,
	current vault.Version,
	self ids.SignerID,
) transfer.Try {
	seat, _ := current.Manifest.SeatOf(self.UUID())

	role := transfer.RoleNew
	if holder, held := base.VaultManifest.HolderOf(seat); held && ids.SignerID(holder.SignerID) == self {
		role = transfer.RoleKept
	}

	return transfer.Try{
		AccountID: a.AccountID, KeyEpoch: manifest.KeyEpoch, VaultID: ids.VaultID(base.VaultManifest.VaultID),
		AttemptID: a.AttemptID, Manifest: manifest.Canonical(), ManifestHash: manifest.Hash(),
		TargetHash: manifest.VaultHash, BaseCertificateHash: base.Hash(), BaseKeyEpoch: base.KeyEpoch,
		Role: role, OwnSeat: seat, ExpiresAt: time.UnixMilli(manifest.ExpiresAtUnixMs).UTC(), AdmittedAt: t.now(),
		Attestation: nil,
	}
}

// errRefusedInUnit ends a storing unit that refused the try, so that it
// rolls back.
var errRefusedInUnit = errors.New("the storing unit refused the try")

// store is the storing unit of a try the first look admitted. It takes the
// vault row, then the settings row when the first look found no account row,
// reads the account row, takes the try row and judges again on what it reads
// under them, the account limit included. A judgement that differs from the
// first look on the version, the base or the node's seat is version_moved,
// and so is an account row the first look did not see. The same try stored
// already is a repeat; a try of the account and key epoch under another
// attempt or manifest is replaced.
func (t *Transfers) store(
	ctx context.Context, a Admission, manifest artifacts.AccountManifest, self ids.SignerID, first admitted,
) (admitted, error) {
	var result admitted

	err := inVaultUnit(ctx, t.manager, t.vaults, t.versions, first.try.VaultID,
		func(ctx context.Context, memory vault.Memory) error {
			var unitErr error

			result, unitErr = t.storeLocked(ctx, a, manifest, self, first, memory)
			if unitErr == nil && result.try == nil {
				return werr.Wrap(errRefusedInUnit)
			}

			return unitErr
		})

	switch {
	case errors.Is(err, errRefusedInUnit):
		return result, nil
	case errors.Is(err, transfer.ErrAttemptReused):
		return refused(transfer.ReasonAttemptReused), nil
	case err != nil:
		return admitted{}, werr.Wrapf(err, "storing the transfer try")
	default:
		return result, nil
	}
}

// underLocks is what the storing unit reads under its locks: the settings,
// nil when the unit takes no settings lock or the node has none; the
// account row, nil when the node holds none; and the stored try of the
// account and key epoch, nil when there is none.
type underLocks struct {
	settings *domainsettings.Settings
	held     *account.Account
	stored   *transfer.Try
}

// storeLocked is the body of the storing unit, after the vault row lock.
func (t *Transfers) storeLocked(
	ctx context.Context,
	a Admission,
	manifest artifacts.AccountManifest,
	self ids.SignerID,
	first admitted,
	memory vault.Memory,
) (admitted, error) {
	rows, err := t.lockRows(ctx, a.AccountID, manifest.KeyEpoch, first.held)
	if err != nil {
		return admitted{}, err
	}

	if rows.held != nil && first.held == nil {
		return refused(transfer.ReasonVersionMoved), nil
	}

	again, err := t.judge(ctx, a, manifest, self, rows.held,
		func(ctx context.Context, vaultID ids.VaultID) (vault.Memory, error) {
			if vaultID == first.try.VaultID {
				return memory, nil
			}

			return t.versions.LoadMemory(ctx, vaultID)
		})
	if err != nil {
		return admitted{}, err
	}

	if moved := movedSince(first, again); moved != nil {
		return *moved, nil
	}

	reason, err := t.underLimit(ctx, a.AccountID, rows)
	if err != nil {
		return admitted{}, err
	}

	if reason != "" {
		return refused(reason), nil
	}

	return again, t.put(ctx, *again.try, rows.stored)
}

// lockRows takes, in the lock order, the settings row when the first look
// found no account row (firstHeld nil), reads the account row and takes the
// try row of the account and key epoch.
func (t *Transfers) lockRows(
	ctx context.Context, accountID ids.AccountID, keyEpoch uint64, firstHeld *account.Account,
) (underLocks, error) {
	var rows underLocks

	if firstHeld == nil {
		settings, found, err := t.settings.GetLockBySingleton(ctx)
		if err != nil {
			return rows, werr.Wrapf(err, "locking the settings")
		}

		if found {
			rows.settings = settings
		}
	}

	held, err := t.heldAccount(ctx, accountID)
	if err != nil {
		return rows, err
	}

	stored, found, err := t.tries.LockTry(ctx, accountID, keyEpoch)
	if err != nil {
		return rows, werr.Wrapf(err, "locking the transfer try")
	}

	if found {
		rows.stored = stored
	}

	rows.held = held

	return rows, nil
}

// movedSince is the answer when the judgement under the locks differs from
// the first look: its refusal when it refused for a reason of its own, and
// version_moved when the target version, the node's seat in it, the base or
// the role moved. Nil when the two agree.
func movedSince(first, again admitted) *admitted {
	if again.refusal != nil {
		return &again
	}

	moved := refused(transfer.ReasonVersionMoved)
	if again.try == nil {
		return &moved
	}

	was, is := first.try, again.try
	if was.VaultID != is.VaultID || was.TargetHash != is.TargetHash ||
		was.BaseCertificateHash != is.BaseCertificateHash || was.BaseKeyEpoch != is.BaseKeyEpoch ||
		was.Role != is.Role || was.OwnSeat != is.OwnSeat {
		return &moved
	}

	return nil
}

// underLimit judges the account limit for an account the node holds no row
// of, under the settings row lock: an account with a try at any key epoch is
// counted already, and any other is refused while the node holds as many
// accounts as its settings allow. An account the node holds a row of is
// counted by that row.
func (t *Transfers) underLimit(
	ctx context.Context, accountID ids.AccountID, rows underLocks,
) (transfer.Reason, error) {
	if rows.held != nil {
		return "", nil
	}

	if rows.settings == nil {
		return transfer.ReasonNoSettings, nil
	}

	counted, err := t.tries.HasTries(ctx, accountID)
	if err != nil {
		return "", werr.Wrapf(err, "reading the account's tries")
	}

	if counted {
		return "", nil
	}

	count, err := t.accounts.CountNonterminal(ctx)
	if err != nil {
		return "", werr.Wrapf(err, "counting the accounts")
	}

	if count >= int64(rows.settings.MaxAccounts) {
		return transfer.ReasonOverLimit, nil
	}

	return "", nil
}

// put stores try under the try row lock: nothing for the same try stored
// already, a replacement of a stored try of another attempt or manifest,
// and an insert otherwise. A failed insert ends the unit with its error.
func (t *Transfers) put(ctx context.Context, try transfer.Try, stored *transfer.Try) error {
	if stored != nil {
		if stored.AttemptID == try.AttemptID && stored.ManifestHash == try.ManifestHash {
			return nil
		}

		err := t.tries.DeleteTry(ctx, try.AccountID, try.KeyEpoch)
		if err != nil {
			return werr.Wrapf(err, "replacing the transfer try")
		}
	}

	inserted, err := t.tries.PutTry(ctx, try)
	if err != nil {
		return werr.Wrapf(err, "storing the transfer try")
	}

	if !inserted {
		return werr.Wrapf(errorz.StorageFailure, "a try the try row lock showed absent was stored already")
	}

	return nil
}

// recordLimitRefusal records a try refused at the account limit on the
// audit chain, once per account, target version and key epoch, in a unit of
// its own after the refused unit ended. A failure to record it does not
// change the answer: the refusal stands, and the failure is logged.
func (t *Transfers) recordLimitRefusal(ctx context.Context, try transfer.Try) {
	err := t.manager.DoOutermost(ctx, func(ctx context.Context) error {
		_, err := t.auditor.AppendIfAbsent(ctx, audit.VaultSubject(try.VaultID),
			audit.EventTypeAccountRefusedMaxAccounts, LimitKey(try.AccountID, try.TargetHash, try.KeyEpoch), t.now())
		if err != nil {
			return werr.Wrapf(err, "recording the refusal at the account limit")
		}

		return nil
	})
	if err != nil {
		log.Error().Ctx(ctx).Err(err).
			Msg("a transfer try refused at the account limit was not recorded on the audit chain")
	}
}
