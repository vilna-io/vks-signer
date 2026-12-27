package transferservice

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/gokern/null"
	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	domainsettings "github.com/vilna-io/vks-signer/internal/domain/settings"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// Transfers admits the tries of transfers of existing accounts to a later
// version of their vault: one try of the node's own per account, at the
// key epoch the hub names, without key generation, for an account it holds and for one it
// holds only the history of. As an issuer it answers a request for its part
// of a restore of a seat of such a try.
//
// Kind: worker-facing surface.
type Transfers struct {
	manager      Manager
	vaults       VaultLocker
	versions     Versions
	accounts     AccountReader
	materials    Materials
	certificates Certificates
	acceptances  Acceptances
	histories    HistoryStore
	recorder     *Histories
	tries        TryStore
	shares       OwnShares
	restores     RestoreStore
	copies       CopyStore
	keys         KeyStore
	library      Library
	custody      Custody
	settings     Settings
	auditor      Auditor
	audits       AuditLookup
	signer       Signer
	chains       chain.Set
	now          func() time.Time
}

// TransfersParams is NewTransfers' argument.
type TransfersParams struct {
	Manager  Manager
	Vaults   VaultLocker
	Versions Versions
	Accounts AccountReader
	// Materials are the node's sealed shares: a kept holder reads its own
	// public share from one when its base records none the node can trust.
	Materials    Materials
	Certificates Certificates
	// Acceptances are the node's acceptances of accounts, which hold the
	// mark of each.
	Acceptances Acceptances
	Histories   HistoryStore
	// Recorder keeps the certificate a request carries as the history of an
	// account the node holds no state of, when that is the try's base, and
	// the certificate of an account the node holds active (RecordHeld).
	Recorder *Histories
	Tries    TryStore
	// OwnShares caches the own public share a kept holder's key
	// attestation names.
	OwnShares OwnShares
	// Restores keeps the attestations and the shares the node restored as a
	// seat's new holder.
	Restores RestoreStore
	// Copies and Keys are the backup copies and the recovery keys the node
	// holds; Library and Custody decrypt and seal an issuer's part with them.
	Copies   CopyStore
	Keys     KeyStore
	Library  Library
	Custody  Custody
	Settings Settings
	Auditor  Auditor
	Audits   AuditLookup
	Signer   Signer
	// Chains is the set of chain families this process serves, which a
	// successor's draft is verified under.
	Chains chain.Set
	Now    func() time.Time
}

// The dependencies the services of this package share, as a constructor
// names one it misses.
const (
	needsManager           = "the transaction manager"
	needsVaultLocker       = "the vault locker"
	needsVaultMemory       = "the vault memory"
	needsAccountReader     = "the account reader"
	needsShareReader       = "the share reader"
	needsCertificateReader = "the certificate reader"
	needsHistoryStore      = "the history store"
	needsTryStore          = "the try store"
	needsRestoreStore      = "the restore store"
	needsIdentitySigner    = "the identity signer"
	needsChains            = "the chain set"
	needsClock             = "the clock"
)

// NewTransfers composes Transfers. Every dependency is required.
func NewTransfers(p TransfersParams) (*Transfers, error) {
	for _, dependency := range []struct {
		missing bool
		what    string
	}{
		{p.Manager == nil, needsManager},
		{p.Vaults == nil, needsVaultLocker},
		{p.Versions == nil, needsVaultMemory},
		{p.Accounts == nil, needsAccountReader},
		{p.Materials == nil, needsShareReader},
		{p.Certificates == nil, needsCertificateReader},
		{p.Acceptances == nil, "the acceptance reader"},
		{p.Histories == nil, needsHistoryStore},
		{p.Recorder == nil, "the history recorder"},
		{p.Tries == nil, needsTryStore},
		{p.OwnShares == nil, "the own public share cache"},
		{p.Restores == nil, needsRestoreStore},
		{p.Copies == nil, "the copy store"},
		{p.Keys == nil, "the recovery key store"},
		{p.Library == nil, "the MPC library"},
		{p.Custody == nil, "the restore custodian"},
		{p.Settings == nil, "the settings"},
		{p.Auditor == nil, "the audit chain"},
		{p.Audits == nil, "the audit lookup"},
		{p.Signer == nil, needsIdentitySigner},
		{len(p.Chains) == 0, needsChains},
		{p.Now == nil, needsClock},
	} {
		if dependency.missing {
			return nil, werr.Wrapf(errorz.BackendFailure, "%s is required", dependency.what)
		}
	}

	return &Transfers{
		manager:      p.Manager,
		vaults:       p.Vaults,
		versions:     p.Versions,
		accounts:     p.Accounts,
		materials:    p.Materials,
		certificates: p.Certificates,
		acceptances:  p.Acceptances,
		histories:    p.Histories,
		recorder:     p.Recorder,
		tries:        p.Tries,
		shares:       p.OwnShares,
		restores:     p.Restores,
		copies:       p.Copies,
		keys:         p.Keys,
		library:      p.Library,
		custody:      p.Custody,
		settings:     p.Settings,
		auditor:      p.Auditor,
		audits:       p.Audits,
		signer:       p.Signer,
		chains:       p.Chains,
		now:          p.Now,
	}, nil
}

// Admission is one frame that asks the node to admit a try: the account and
// attempt the frame names, the manifest it carries and the proofs of a spent
// key epoch beside it. BaseKeyEpoch is set on the manifest door only, and
// Certificate, the certificate a request carries, on the request door only.
type Admission struct {
	AccountID    ids.AccountID
	AttemptID    ids.AttemptID
	Manifest     []byte
	BaseKeyEpoch null.Null[uint64]
	Certificate  *pairing.CertificateFrame
	// Proofs are the holders' acceptances the hub names as proofs that a key
	// epoch above the node's floor was spent. Nothing of them is stored.
	Proofs []pairing.SignedArtifact
}

// admitted is what admitting a frame came to. Exactly one of try, signed,
// silent and refusal is set: the try the node stores, a refusal of the
// target version or of the node's seat in it that the request door answers
// signed, a reason the frame gets no answer, or the refusal answered with an
// error frame. target, base, held and memory are what the judgement read,
// and self is the node, set beside an admitted try.
// atLimit is set beside a refusal at the account limit.
type admitted struct {
	try     *transfer.Try
	signed  artifacts.RestoreRefusal
	silent  transfer.Reason
	refusal *transfer.Refusal
	target  vault.Version
	base    *artifacts.AccountCertificate
	held    *account.Account
	memory  vault.Memory
	atLimit *limitRefusal
	self    ids.SignerID
}

// limitRefusal is the fact a refusal at the account limit is recorded under
// on the audit chain: the vault it is filed under and its key, and whether
// the chain holds it already.
type limitRefusal struct {
	vaultID  ids.VaultID
	key      string
	recorded bool
}

// overLimit is the refusal of try at the account limit; recorded says
// whether the audit chain holds it already.
func overLimit(try transfer.Try, recorded bool) admitted {
	result := refused(transfer.ReasonOverLimit)
	result.atLimit = &limitRefusal{
		vaultID: try.VaultID, key: LimitKey(try.AccountID, try.TargetHash), recorded: recorded,
	}

	return result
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

func signedRefusal(
	refusal artifacts.RestoreRefusal,
	target vault.Version,
	base *artifacts.AccountCertificate,
) admitted {
	var result admitted
	result.signed, result.target, result.base = refusal, target, base

	return result
}

// AdmitManifest admits the try an account manifest above key epoch zero
// asks for. An admitted try is answered with its key attestation: for a
// holder that keeps its seat, the one signed when the try was first
// admitted on this door; for a seat's new holder, the one stored with its
// restored share. A new holder's try without one has nothing set, and the
// node answers it with no frame. Silent is set when the node cannot judge
// the manifest yet; every other case is a Refusal, a refusal of the key
// attestation included, which leaves the try stored. The manifest door
// answers the refusals the request door signs with the error frame.
//
// A refusal of the key epoch carries the node's stored acceptance of the
// account as Mark, when it holds one, so that the hub learns the floor the
// node judged against; nothing is signed for it.
//
// An error beside a Refusal is a refusal at the account limit the node
// failed to record on the audit chain: the refusal stands and is answered,
// and the error is the caller's to report. An error with no Refusal is the
// node's own failure, and the frame is handled again from the start.
func (t *Transfers) AdmitManifest(ctx context.Context, a Admission) (transfer.Outcome, error) {
	result, err := t.admit(ctx, a)
	if err != nil && result.refusal == nil {
		return transfer.Outcome{}, err
	}

	if result.refusal != nil && result.refusal.Reason == transfer.ReasonEpochRefused {
		return t.toldMark(ctx, a.AccountID, result.refusal)
	}

	outcome, attestErr := t.manifestOutcome(ctx, result)
	if attestErr != nil {
		return transfer.Outcome{}, attestErr
	}

	return outcome, err
}

// manifestOutcome is the manifest door's answer to what admitting came to:
// the refusal, the refusal of the version or the seat the request door
// signs, silence, or the key attestation of an admitted try.
func (t *Transfers) manifestOutcome(ctx context.Context, result admitted) (transfer.Outcome, error) {
	var outcome transfer.Outcome

	switch {
	case result.refusal != nil:
		outcome.Refusal = result.refusal
	case result.signed == artifacts.RestoreRefusalNoSeat:
		outcome.Refusal = &transfer.Refusal{Expired: false, Reason: transfer.ReasonNoSeat}
	case result.signed != "":
		outcome.Refusal = &transfer.Refusal{Expired: false, Reason: transfer.ReasonVersionNotCurrent}
	case result.try == nil:
		outcome.Silent = result.silent
	default:
		attestation, reason, attestErr := t.keyAttestation(ctx, *result.try)
		if attestErr != nil {
			return transfer.Outcome{}, attestErr
		}

		if reason != "" {
			outcome.Refusal = refused(reason).refusal
		}

		outcome.KeyAttestation = attestation
	}

	return outcome, nil
}

// toldMark is the refusal of a manifest's key epoch with the node's stored
// acceptance of the account beside it, read after the judgement with
// nothing locked; the refusal alone when the node accepted nothing of the
// account. A failure to read the row is the node's own, and the frame is
// handled again.
func (t *Transfers) toldMark(
	ctx context.Context, accountID ids.AccountID, refusal *transfer.Refusal,
) (transfer.Outcome, error) {
	stored, found, err := t.acceptances.Get(ctx, accountID)
	if err != nil {
		return transfer.Outcome{}, werr.Wrapf(err, "reading the account's acceptance to tell")
	}

	outcome := refusedAs(refusal)
	if found {
		outcome.Mark = stored.Bytes
	}

	return outcome, nil
}

// admit judges a and stores the try it asks for, for both doors, in this
// order: the manifest; the base the try starts from; the vault and the
// account the base names; the target version; the node's seat in it; that
// the target is later than the base; on the manifest door the base key
// epoch the manifest names; the proofs of a spent key epoch the frame
// names; the key epoch, unless the frame repeats the account's stored try;
// the node's role; and the account limit.
//
// Everything is judged first in one consistent read, the account limit
// included. Only a try that passed opens the storing unit, which takes the
// vault row, the settings row when no provisioning or active account row
// counts the account, and the account's try row, in that order, and judges
// again on what it reads under them: it is the authority for admitting. A
// try refused at the account limit is recorded on the audit chain once per
// account, target version and key epoch, in a unit of its own after any
// storing unit ended; a refusal the chain holds already is answered from
// the read alone. A failure to record
// it is returned beside the refusal, which stands.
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

	first, err := t.firstLook(ctx, a, *manifest, self)
	if err != nil {
		return admitted{}, err
	}

	if first.try == nil {
		return first, t.recordLimitRefusal(ctx, first.atLimit)
	}

	result, err := t.store(ctx, a, *manifest, self, first)
	if err != nil {
		return admitted{}, err
	}

	result.self = self.SignerID

	return result, t.recordLimitRefusal(ctx, result.atLimit)
}

// firstLook is the first judgement. On the request door, a request for an
// account the node holds no base of keeps the certificate it carries as the
// account's history, and is judged again on it: a certificate refused is an
// error frame, and one the node cannot judge yet leaves the request silent.
func (t *Transfers) firstLook(
	ctx context.Context, a Admission, manifest artifacts.AccountManifest, self domainsigner.Identity,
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
	case transfer.RecordedStored, transfer.RecordedRepeated:
		return t.look(ctx, a, manifest, self)
	default:
		return admitted{}, werr.Wrapf(errorz.BackendFailure, "keeping a certificate came to %q", recorded)
	}
}

// look judges a in one consistent read, on the account row and the
// account's stored try as they stand.
func (t *Transfers) look(
	ctx context.Context, a Admission, manifest artifacts.AccountManifest, self domainsigner.Identity,
) (admitted, error) {
	var result admitted

	err := t.manager.DoConsistentRead(ctx, func(ctx context.Context) error {
		rows, err := t.readRows(ctx, a.AccountID)
		if err != nil {
			return err
		}

		result, err = t.judge(ctx, a, manifest, self, rows, t.versions.LoadMemory)
		if err != nil || result.try == nil || countedByRow(rows.held) {
			return err
		}

		result, err = t.limitOnRead(ctx, result)

		return err
	})
	if err != nil {
		return admitted{}, werr.Wrapf(err, "judging the transfer")
	}

	return result, nil
}

// limitOnRead judges the account limit in the first look, for an account
// no row counts (countedByRow), on the settings as they stand: a refusal
// there opens no storing unit, and one the audit chain holds already opens
// no unit at all. A try it passes is judged again under the settings lock.
func (t *Transfers) limitOnRead(ctx context.Context, result admitted) (admitted, error) {
	settings, found, err := t.settings.Get(ctx)
	if err != nil {
		return admitted{}, werr.Wrapf(err, "reading the settings")
	}

	if !found {
		settings = nil
	}

	reason, err := t.limitReason(ctx, result.try.AccountID, settings)
	if err != nil {
		return admitted{}, err
	}

	if reason == "" {
		return result, nil
	}

	if reason != transfer.ReasonOverLimit {
		return refused(reason), nil
	}

	refusal := overLimit(*result.try, false)

	_, recorded, err := t.audits.FindByTypeAndPayload(ctx,
		audit.EventTypeAccountRefusedMaxAccounts, refusal.atLimit.key)
	if err != nil {
		return admitted{}, werr.Wrapf(err, "reading the audit chain for the refusal")
	}

	refusal.atLimit.recorded = recorded

	return refusal, nil
}

// readRows reads, with nothing locked, the account row and the account's
// stored try, whatever its key epoch.
func (t *Transfers) readRows(ctx context.Context, accountID ids.AccountID) (underLocks, error) {
	var rows underLocks

	held, err := t.heldAccount(ctx, accountID)
	if err != nil {
		return rows, err
	}

	stored, found, err := t.tries.AccountTry(ctx, accountID)
	if err != nil {
		return rows, werr.Wrapf(err, "reading the account's try")
	}

	if found {
		rows.stored = stored
	}

	rows.held = held

	return rows, nil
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
// unit or read gives: rows holds the node's account row and the account's
// stored try, and memoryOf reads the node's memory of the base's vault.
func (t *Transfers) judge(
	ctx context.Context,
	a Admission,
	manifest artifacts.AccountManifest,
	self domainsigner.Identity,
	rows underLocks,
	memoryOf func(ctx context.Context, vaultID ids.VaultID) (vault.Memory, error),
) (admitted, error) {
	found, decided, err := t.ground(ctx, a, manifest, rows.held, memoryOf)
	if err != nil {
		return admitted{}, err
	}

	if decided != nil {
		return *decided, nil
	}

	return t.judgeTarget(ctx, a, manifest, self, rows, found)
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

	taken, reason, err := t.base(ctx, a.AccountID, held, memoryOf)
	if err != nil {
		return found, nil, err
	}

	if reason != "" {
		return decidedBy(found, refusedOrSilent(reason))
	}

	base, memory := taken.certificate, taken.memory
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

// countedByRow reports whether the account row held, nil when the node
// holds none, counts the account against the account limit: a provisioning
// or active row does, and a failed one, whose key generation never
// completed, does not.
func countedByRow(held *account.Account) bool {
	return held != nil && (held.State == account.StateProvisioning || held.State == account.StateActive)
}

// sameRowState reports whether two reads of the account row agree on
// whether there is one and on its state.
func sameRowState(was, is *account.Account) bool {
	if was == nil || is == nil {
		return was == is
	}

	return was.State == is.State
}

// judgeTarget judges the target version, the node's seat in it, the
// epochs, and the node's role, on the grounds the try stands on. A frame of
// the account's stored try -- its attempt and its manifest -- is a repeat:
// its key epoch was judged when the try was stored, and since then the
// node may have signed at that epoch, which raised its mark there, so the
// floor and the window are not judged again for it. Every other check,
// its proofs' validity included, is.
func (t *Transfers) judgeTarget(
	ctx context.Context,
	a Admission,
	manifest artifacts.AccountManifest,
	self domainsigner.Identity,
	rows underLocks,
	found grounds,
) (admitted, error) {
	current, silent, signed := standing(found.memory, manifest.VaultHash, self.SignerID)
	if silent != "" {
		return silenced(silent), nil
	}

	if signed != "" {
		var target vault.Version
		if found.target != nil {
			target = *found.target
		}

		return signedRefusal(signed, target, found.base), nil
	}

	reason, err := t.checkEpochs(ctx, a, manifest, epochGrounds{
		base: found.base, memory: found.memory, target: current, self: self,
		repeat: repeatsTry(rows.stored, a.AttemptID, manifest.Hash()),
	})
	if err != nil {
		return admitted{}, err
	}

	if reason != "" {
		return refusedOrSilent(reason), nil
	}

	try, mismatch := t.tryOf(a, manifest, found.base, current, self.SignerID)
	if mismatch != "" {
		return refused(mismatch), nil
	}

	var result admitted
	result.try, result.target, result.base, result.held, result.memory = &try, current, found.base, rows.held, found.memory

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

// takenBase is the final certificate a try starts from and the node's
// memory of its vault.
type takenBase struct {
	certificate *artifacts.AccountCertificate
	memory      vault.Memory
}

// base is the final certificate the try starts from and the node's memory
// of its vault: the active certificate of an account the node holds as
// active, and otherwise -- no account row, or a row of a key generation
// that is provisioning or failed -- the history row of the certificate the
// node would take as the account's state (historyBase). base_not_yet when
// it holds neither.
func (t *Transfers) base(
	ctx context.Context,
	accountID ids.AccountID,
	held *account.Account,
	memoryOf func(ctx context.Context, vaultID ids.VaultID) (vault.Memory, error),
) (takenBase, transfer.Reason, error) {
	if held == nil || held.State != account.StateActive {
		return t.historyBase(ctx, accountID, memoryOf)
	}

	certificate, err := t.activeCertificate(ctx, held)
	if err != nil {
		return takenBase{}, "", err
	}

	memory, err := memoryOf(ctx, ids.VaultID(certificate.VaultManifest.VaultID))
	if err != nil {
		return takenBase{}, "", werr.Wrapf(err, "reading the base's vault")
	}

	return takenBase{certificate: certificate, memory: memory}, "", nil
}

// historyBase is the history row of the account the node would take as its
// state (account.CurrentOf) among the rows whose version lies on the node's
// chain of their vault, with the node's memory of that vault. A row off the
// chain is no base: the node cannot place it, so a node without a row on
// the chain holds no base yet. The version of the base need not seat the
// node. Every row of an account names one vault: rows of two vaults are a
// defect of the node's own storage.
func (t *Transfers) historyBase(
	ctx context.Context,
	accountID ids.AccountID,
	memoryOf func(ctx context.Context, vaultID ids.VaultID) (vault.Memory, error),
) (takenBase, transfer.Reason, error) {
	var none takenBase

	states, err := t.histories.States(ctx, accountID)
	if err != nil {
		return none, "", werr.Wrapf(err, "reading the account history")
	}

	if len(states) == 0 {
		return none, transfer.ReasonBaseNotYet, nil
	}

	vaultID := states[0].VaultID
	if slices.ContainsFunc(states, func(state transfer.HistoryState) bool { return state.VaultID != vaultID }) {
		return none, "", werr.Wrapf(errorz.StorageFailure, "the account history names two vaults")
	}

	memory, err := memoryOf(ctx, vaultID)
	if err != nil {
		return none, "", werr.Wrapf(err, "reading the history's vault")
	}

	placed := placedOnChain(memory, states)
	if len(placed) == 0 {
		return none, transfer.ReasonBaseNotYet, nil
	}

	current, err := account.CurrentOf(placed)
	if err != nil {
		return none, "", werr.Wrapf(errors.Join(errorz.StorageFailure, err), "ordering the account history")
	}

	certificate, err := t.historyCertificate(ctx, accountID, current)
	if err != nil {
		return none, "", err
	}

	return takenBase{certificate: certificate, memory: memory}, "", nil
}

// placedOnChain is each of states whose version lies on the node's chain in
// memory, placed at its index there.
func placedOnChain(memory vault.Memory, states []transfer.HistoryState) []account.CertifiedState {
	placed := make([]account.CertifiedState, 0, len(states))

	for _, state := range states {
		index, onChain := memory.ChainIndex(state.VaultHash)
		if onChain {
			placed = append(placed, account.CertifiedState{
				CertificateHash: state.CertificateHash, KeyEpoch: state.KeyEpoch, ChainIndex: index,
			})
		}
	}

	return placed
}

// historyCertificate is the certificate of the account's history row in
// state, read from its file.
func (t *Transfers) historyCertificate(
	ctx context.Context, accountID ids.AccountID, state account.CertifiedState,
) (*artifacts.AccountCertificate, error) {
	history, found, err := t.histories.ByHash(ctx, accountID, state.CertificateHash)
	if err != nil {
		return nil, werr.Wrapf(err, "reading the account history")
	}

	if !found {
		return nil, werr.Wrapf(errorz.StorageFailure, "a history row the account's states name is not stored")
	}

	certificate, err := artifacts.DecodeAccountCertificateFile(history.File)
	if err != nil || certificate.KeyEpoch != state.KeyEpoch || certificate.Hash() != state.CertificateHash {
		return nil, werr.Wrapf(errorz.StorageFailure, "the stored account history is not the certificate it names")
	}

	return certificate, nil
}

// activeCertificate is the active certificate of an account the node holds.
func (t *Transfers) activeCertificate(
	ctx context.Context, held *account.Account,
) (*artifacts.AccountCertificate, error) {
	return activeCertificateOf(ctx, t.certificates, held)
}

// activeCertificateOf is the active certificate of an account the node
// holds, read from certificates.
func activeCertificateOf(
	ctx context.Context, certificates Certificates, held *account.Account,
) (*artifacts.AccountCertificate, error) {
	activeHash, active := held.ActiveCertificateHash.Get()
	if !active {
		return nil, werr.Wrapf(errorz.StorageFailure, "an active account has no active certificate")
	}

	stored, found, err := certificates.GetByAccountIDAndKeyEpoch(ctx, held.AccountID, held.KeyEpoch)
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
	if restoredMarked(memory) {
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

// restoredMarked reports whether the node marked the vault as restored from
// a backup: it then takes part in no transfer of the vault's accounts,
// whichever frame asks.
func restoredMarked(memory vault.Memory) bool {
	return memory.Vault != nil && memory.Vault.RestoredFromBackup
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

// epochGrounds are what the epochs of a frame are judged on: the base, the
// node's memory of its vault, the target version as the node's current
// final one, the node itself, and whether the frame repeats the account's
// stored try.
type epochGrounds struct {
	base   *artifacts.AccountCertificate
	memory vault.Memory
	target vault.Version
	self   domainsigner.Identity
	repeat bool
}

// repeatsTry reports whether stored, nil when the account has no try, is
// the try of attemptID under the manifest with manifestHash.
func repeatsTry(stored *transfer.Try, attemptID ids.AttemptID, manifestHash string) bool {
	return stored != nil && stored.AttemptID == attemptID && stored.ManifestHash == manifestHash
}

// checkEpochs, in this order, refuses a target that is not later on the
// node's chain than the base; on the manifest door, judges the base key
// epoch the manifest names (statedBase); judges the proofs of a spent key
// epoch the frame names (spentEpochs); and, unless the frame repeats the
// stored try, refuses a key epoch outside the epochs the node admits above
// the base and its mark, the floor raised by the proofs under the target's
// access rule (account.CheckTransferEpoch).
func (t *Transfers) checkEpochs(
	ctx context.Context, a Admission, manifest artifacts.AccountManifest, facts epochGrounds,
) (transfer.Reason, error) {
	base := facts.base
	targetDepth, _ := facts.memory.ChainIndex(manifest.VaultHash)

	baseDepth, onChain := facts.memory.ChainIndex(base.VaultHash)
	if !onChain || targetDepth <= baseDepth {
		return transfer.ReasonVersionNotLater, nil
	}

	if stated, named := a.BaseKeyEpoch.Get(); named && stated != base.KeyEpoch {
		return t.statedBase(ctx, a.AccountID, stated, base.KeyEpoch)
	}

	proofs, reason, err := spentEpochs(manifest, facts.target, base, a.Proofs, facts.self)
	if err != nil || reason != "" || facts.repeat {
		return reason, err
	}

	return t.checkKeyEpoch(ctx, a.AccountID, manifest.KeyEpoch, base.KeyEpoch, proofs, facts.target)
}

// checkKeyEpoch refuses a key epoch outside the window above the floor: the
// greater of the base's key epoch and the node's mark, raised by the valid
// proofs under the target's access rule.
func (t *Transfers) checkKeyEpoch(
	ctx context.Context, accountID ids.AccountID, keyEpoch, baseEpoch uint64, proofs []account.SpentEpoch,
	target vault.Version,
) (transfer.Reason, error) {
	mark, err := t.mark(ctx, accountID)
	if err != nil {
		return "", err
	}

	err = account.CheckTransferEpoch(keyEpoch, baseEpoch, mark, proofs, authorizedBy(target))
	if errors.Is(err, account.ErrTransferEpochRefused) {
		return transfer.ReasonEpochRefused, nil
	}

	if err != nil {
		return "", werr.Wrapf(err, "judging the key epoch")
	}

	return "", nil
}

// statedBase judges a base key epoch the manifest names other than chosen,
// the key epoch of the base the node takes. One above chosen at which the
// node holds neither a certificate row nor a history row of the account is
// base_not_yet: the certificate has not reached the node yet, and the hub
// sends the manifest again. One below chosen, or one at which the node holds
// a certificate it does not take as the account's state, is
// base_epoch_mismatch.
func (t *Transfers) statedBase(
	ctx context.Context, accountID ids.AccountID, stated, chosen uint64,
) (transfer.Reason, error) {
	if stated < chosen {
		return transfer.ReasonBaseEpochMismatch, nil
	}

	// An epoch no column stores names no row the node can hold.
	if !account.StorableEpoch(stated) {
		return transfer.ReasonBaseNotYet, nil
	}

	_, certified, err := t.certificates.GetByAccountIDAndKeyEpoch(ctx, accountID, int64(stated))
	if err != nil {
		return "", werr.Wrapf(err, "reading the account certificate")
	}

	if certified {
		return transfer.ReasonBaseEpochMismatch, nil
	}

	states, err := t.histories.States(ctx, accountID)
	if err != nil {
		return "", werr.Wrapf(err, "reading the account history")
	}

	for _, state := range states {
		if state.KeyEpoch == stated {
			return transfer.ReasonBaseEpochMismatch, nil
		}
	}

	return transfer.ReasonBaseNotYet, nil
}

// mark is the node's mark of the account, read from its acceptance row
// whether or not the node holds the account; absent when it accepted none.
// The row rises only under the vault row lock, which the storing unit holds
// when it judges again.
func (t *Transfers) mark(ctx context.Context, accountID ids.AccountID) (null.Null[uint64], error) {
	stored, found, err := t.acceptances.Get(ctx, accountID)
	if err != nil {
		return null.Null[uint64]{}, werr.Wrapf(err, "reading the account's acceptance")
	}

	if !found {
		return null.Null[uint64]{}, nil
	}

	return account.MarkOf(stored), nil
}

// tryOf is the try the judgement admits. The node keeps its seat's share
// when the base's version holds that seat by the node itself, the same
// holder by signer id and both key fingerprints as the target records, and
// restores it as the seat's new holder when the base's version seats the
// node nowhere. holder_mismatch refuses the two states between: the seat's
// holder in the base has the node's signer id under other fingerprints, or
// the node holds another seat in the base. A final version never leads to
// either, so the refusal only keeps a key attestation from being signed for
// one.
func (t *Transfers) tryOf(
	a Admission,
	manifest artifacts.AccountManifest,
	base *artifacts.AccountCertificate,
	current vault.Version,
	self ids.SignerID,
) (transfer.Try, transfer.Reason) {
	seat, _ := current.Manifest.SeatOf(self.UUID())
	own, _ := current.Manifest.HolderOf(seat)

	var none transfer.Try

	role := transfer.RoleNew
	if holder, held := base.VaultManifest.HolderOf(seat); held && ids.SignerID(holder.SignerID) == self {
		if !vault.SameHolder(holder, own) {
			return none, transfer.ReasonHolderMismatch
		}

		role = transfer.RoleKept
	} else if _, seated := base.VaultManifest.SeatOf(self.UUID()); seated {
		return none, transfer.ReasonHolderMismatch
	}

	return transfer.Try{
		AccountID: a.AccountID, KeyEpoch: manifest.KeyEpoch, VaultID: ids.VaultID(base.VaultManifest.VaultID),
		AttemptID: a.AttemptID, Manifest: manifest.Canonical(), ManifestHash: manifest.Hash(),
		TargetHash: manifest.VaultHash, BaseCertificateHash: base.Hash(), BaseKeyEpoch: base.KeyEpoch,
		Role: role, OwnSeat: seat, ExpiresAt: time.UnixMilli(manifest.ExpiresAtUnixMs).UTC(), AdmittedAt: t.now(),
		Attestation: nil, KeyAttestation: nil,
	}, ""
}

// errRefusedInUnit ends a storing unit that refused the try, so that it
// rolls back.
var errRefusedInUnit = errors.New("the storing unit refused the try")

// store is the storing unit of a try the first look admitted. It takes the
// vault row, then the settings row when no account row counted the account
// in the first look (countedByRow), reads the account row, takes the
// account's try row and judges again on what it reads under them, the
// account limit included. A judgement that differs from the first look on
// the version, the base or the node's seat is version_moved, and so is an
// account row whose presence or state differs from the first look's. The
// same try stored already is a repeat; the account's try under another
// attempt or manifest, at any key epoch, is replaced.
func (t *Transfers) store(
	ctx context.Context, a Admission, manifest artifacts.AccountManifest, self domainsigner.Identity, first admitted,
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

// underLocks is what the storing unit reads under its locks, and the first
// look reads without them: the settings, nil when the unit takes no
// settings lock or the node has none, and always nil in the first look; the
// account row, nil when the node holds none; and the account's stored try,
// whatever its key epoch, nil when there is none.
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
	self domainsigner.Identity,
	first admitted,
	memory vault.Memory,
) (admitted, error) {
	rows, err := t.lockRows(ctx, a.AccountID, first.held)
	if err != nil {
		return admitted{}, err
	}

	if !sameRowState(first.held, rows.held) {
		return refused(transfer.ReasonVersionMoved), nil
	}

	again, err := t.judge(ctx, a, manifest, self, rows,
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

	limited, err := t.limitLocked(ctx, *first.try, rows)
	if err != nil || limited.refusal != nil {
		return limited, err
	}

	return again, t.put(ctx, *again.try, rows.stored)
}

// limitLocked judges the account limit under the settings row lock for an
// account no row counts (countedByRow). The answer has a refusal set when it
// refuses, and nothing set when the try may be stored.
func (t *Transfers) limitLocked(ctx context.Context, try transfer.Try, rows underLocks) (admitted, error) {
	var passed admitted

	if countedByRow(rows.held) {
		return passed, nil
	}

	reason, err := t.limitReason(ctx, try.AccountID, rows.settings)
	if err != nil {
		return admitted{}, err
	}

	if reason == transfer.ReasonOverLimit {
		return overLimit(try, false), nil
	}

	if reason != "" {
		return refused(reason), nil
	}

	return passed, nil
}

// lockRows takes, in the lock order, the settings row when no account row
// counted the account in the first look (firstHeld, nil when it found
// none), reads the account row and takes the account's try row, whatever
// its key epoch.
func (t *Transfers) lockRows(
	ctx context.Context, accountID ids.AccountID, firstHeld *account.Account,
) (underLocks, error) {
	var rows underLocks

	if !countedByRow(firstHeld) {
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

	stored, found, err := t.tries.LockAccountTry(ctx, accountID)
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

// limitReason judges the account limit for an account no row counts,
// against settings, nil when the node has none: an account with a try, or
// with an acceptance of the node's above key epoch zero, is counted already,
// and any other is refused while the node holds as many accounts as its
// settings allow.
func (t *Transfers) limitReason(
	ctx context.Context, accountID ids.AccountID, settings *domainsettings.Settings,
) (transfer.Reason, error) {
	if settings == nil {
		return transfer.ReasonNoSettings, nil
	}

	counted, err := t.countedAlready(ctx, accountID)
	if err != nil || counted {
		return "", err
	}

	count, err := t.accounts.CountNonterminal(ctx)
	if err != nil {
		return "", werr.Wrapf(err, "counting the accounts")
	}

	if count >= int64(settings.MaxAccounts) {
		return transfer.ReasonOverLimit, nil
	}

	return "", nil
}

// countedAlready reports whether the account limit counts the account
// without a provisioning or active row: through its try, or through the
// node's acceptance of a successor of it, above key epoch zero. An
// acceptance at key epoch zero is of an account the node made, which its
// own row counts.
func (t *Transfers) countedAlready(ctx context.Context, accountID ids.AccountID) (bool, error) {
	_, tried, err := t.tries.AccountTry(ctx, accountID)
	if err != nil {
		return false, werr.Wrapf(err, "reading the account's try")
	}

	if tried {
		return true, nil
	}

	accepted, found, err := t.acceptances.Get(ctx, accountID)
	if err != nil {
		return false, werr.Wrapf(err, "reading the account's acceptance")
	}

	return found && accepted.KeyEpoch >= 1, nil
}

// put stores try under the try row lock: nothing for the same try stored
// already, a replacement of the account's stored try of another attempt or
// manifest, whatever its key epoch, and an insert otherwise. A replaced try
// goes with everything stored for it. A failed insert ends the unit with
// its error.
func (t *Transfers) put(ctx context.Context, try transfer.Try, stored *transfer.Try) error {
	if stored != nil {
		if stored.AttemptID == try.AttemptID && stored.ManifestHash == try.ManifestHash {
			return nil
		}

		err := t.tries.DeleteTry(ctx, stored.AccountID, stored.KeyEpoch)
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

// recordLimitRefusal records a refusal at the account limit on the audit
// chain, once per account and target version, in a unit of its own.
// Nothing is done for no refusal, or for one the chain holds already.
func (t *Transfers) recordLimitRefusal(ctx context.Context, refusal *limitRefusal) error {
	if refusal == nil || refusal.recorded {
		return nil
	}

	err := t.manager.DoOutermost(ctx, func(ctx context.Context) error {
		_, err := t.auditor.AppendIfAbsent(ctx, audit.VaultSubject(refusal.vaultID),
			audit.EventTypeAccountRefusedMaxAccounts, refusal.key, t.now())
		if err != nil {
			return werr.Wrapf(err, "appending the refusal")
		}

		return nil
	})
	if err != nil {
		return werr.Wrapf(err, "recording a transfer try refused at the account limit")
	}

	return nil
}
