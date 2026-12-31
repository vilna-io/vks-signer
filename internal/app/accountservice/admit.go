package accountservice

import (
	"context"
	"errors"
	"math"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// Admit is the manager's explicit act that starts an account: the manifest is
// judged against the vault version it names, which must be this signer's
// current final version of the vault, the suites this build runs and the
// ceiling the manager set, and only
// then does the account and its first epoch appear — together, in one
// transaction, as PROVISIONING and PREPARING.
//
// The gates run in the order the architecture states them, and the order is
// observable: a foreign vault hash is answered as a vault problem before the
// suite is ever consulted, and the suite before the ceiling. A caller probing
// this surface learns nothing about stored vaults from a manifest this build
// could not run anyway.
//
// Structural validation comes FIRST, before the stored account is even looked
// for. It is not a gate on stored state — a manifest that was admitted passed
// it once and passes it again — so running it early costs a converging repeat
// nothing, and it is what keeps a MALFORMED manifest reusing a stored account
// id from reaching the convergence branch, where deriving its chain family
// fails with an untyped error and the manager reads a 500 for what is a
// refusable input.
//
// Idempotency is by AccountID: a repeated announcement of the SAME manifest
// converges on the stored account without re-running the remaining gates — a
// repeat under a ceiling the first call filled must still answer with the
// account — while the same AccountID with DIFFERENT immutable input is a
// conflict. The row is the record of what was admitted, not a slot to rewrite.
//
// The convergence read below is a FAST PATH and not the rule. A Hub
// reconciliation pass re-announces every due account, so the common case is a
// repeat, and answering it without opening a transaction is worth one read.
// The rule itself lives inside the admission transaction, under the lock,
// because two announcements of ONE manifest both miss this read.
//
// Admit is the STANDALONE door: the decision, its write and the evidence of a
// refusal, each in the transaction it belongs to. The signer's ceremony path
// needs the same decision inside a wider transaction — an account admitted
// beside an attempt the Hub may not adopt would hold the vault's one
// key-generation slot forever — so it composes the same two halves itself
// (Admissions.Start). This method is the composition, not a second
// implementation of either half.
func (s *Lifecycle) Admit(ctx context.Context, manifest artifacts.AccountManifest) (*account.Account, error) {
	admitted, owner, err := s.AdmitInTransaction(ctx, manifest)
	if err != nil {
		return nil, s.RecordAdmissionRefusal(ctx, owner, manifest, err)
	}

	return admitted, nil
}

// AdmitInTransaction is the whole admission decision and its write, joining
// the caller's transaction when it holds one.
//
// It records NOTHING about a refusal, and that omission is the reason it is a
// method of its own: the evidence of a refused admission has to outlive the
// rollback the refusal causes, so appending it is a separate step the caller
// takes after its own transaction has ended (RecordAdmissionRefusal).
//
// The second return is the vault version the admission targeted, because its
// vault is the subject the evidence is filed under — no account exists to
// name, the refusal being what stopped one being born. It is nil for a
// refusal taken before the vault was resolved, and for a repeat that
// converged on the stored account.
func (s *Lifecycle) AdmitInTransaction(
	ctx context.Context, manifest artifacts.AccountManifest,
) (*account.Account, *vault.Version, error) {
	err := manifest.Validate()
	if err != nil {
		return nil, nil, werr.Wrapf(
			errors.Join(errorz.AccountManifestInvalid, err),
			"the account manifest is malformed",
		)
	}

	// A key epoch above zero names a later key of an existing account, which
	// this signer never generates. It is refused before the stored account is
	// read, so a held account is not answered as a conflict and an unknown one
	// is not admitted; artifact.CheckAccountManifest refuses it on the ceremony
	// path before admission is reached, and this line keeps every other door
	// to admission the same.
	if manifest.KeyEpoch > 0 {
		return nil, nil, werr.Wrapf(
			errorz.AccountManifestInvalid,
			"the account manifest names key epoch %d; this signer generates keys only at epoch zero",
			manifest.KeyEpoch,
		)
	}

	// The key epoch is an untrusted uint64 on the wire and a signed int64 in
	// every column that stores it. The refusal above covers every epoch this
	// bound does; the bound stays so that the cast below never wraps an epoch
	// into a negative one the database's own CHECK would reject as a storage
	// fault the Hub redelivers forever, whatever epochs are admitted.
	if manifest.KeyEpoch > math.MaxInt64 {
		return nil, nil, werr.Wrapf(
			errorz.AccountManifestInvalid,
			"the account manifest names key epoch %d, beyond what this signer stores",
			manifest.KeyEpoch,
		)
	}

	existing, found, err := s.accounts.GetByAccountID(ctx, ids.AccountID(manifest.AccountID))
	if err != nil {
		return nil, nil, werr.Wrapf(err, "reading the stored account")
	}

	if found {
		converged, convergeErr := converge(existing, manifest)

		return converged, nil, convergeErr
	}

	owner, err := s.admittedVault(ctx, manifest)
	if err != nil {
		return nil, nil, err
	}

	err = s.supportedSuite(manifest)
	if err != nil {
		return nil, owner, err
	}

	admitted, err := s.commit(ctx, owner, manifest)

	return admitted, owner, err
}

// converge answers a repeated announcement from the stored row.
//
// The comparison is over the immutable input — the account id, the manifest
// hash and the manifest bytes — so it needs a candidate built the way the row
// was. The stored row's own vault and instants stand in for what admission
// supplied, because SameImmutableInput reads neither.
func converge(
	existing *account.Account,
	manifest artifacts.AccountManifest,
) (*account.Account, error) {
	candidate, err := account.NewAccount(existing.VaultID, manifest, existing.CreatedAt)
	if err != nil {
		// Unreachable for a manifest that passed Validate above, and refused
		// with the input's own code rather than a bare wrap: an address format
		// this build derives no family for is a fact about the manifest, not
		// about this signer's health.
		return nil, werr.Wrapf(
			errors.Join(errorz.AccountAddressFormatUnsupported, err),
			"deriving the announced account's chain family",
		)
	}

	if !existing.SameImmutableInput(candidate) {
		return nil, werr.Wrapf(
			errorz.AccountImmutableMismatch,
			"account %s was already admitted under a different manifest",
			existing.AccountID,
		)
	}

	return existing, nil
}

// admittedVault resolves the manifest's vault hash to a vault version on this
// signer's chain: the first version of a vault its manager accepted or that
// the node joined through a later version, or a later version it stored as
// final. The consent is the whole point of the
// door: a vault that is merely invited, or one the manager rejected or let
// expire, is not a foundation for an account, whatever its roster promises.
// A version that is not on the chain does not become one by being named. Of
// the versions on the chain, only the current final one takes a new account
// (currentVersion).
//
// A later version off the chain, and the first version of a vault this
// signer is still joining, are answered as a hash this signer does not hold:
// neither was ever a vault the manager could have accepted here, and a
// distinct answer would tell the Hub what this signer stores. The first
// version of an invited, rejected or expired vault keeps its own refusal.
func (s *Lifecycle) admittedVault(
	ctx context.Context,
	manifest artifacts.AccountManifest,
) (*vault.Version, error) {
	owner, found, err := s.vaults.VersionByHash(ctx, manifest.VaultHash)
	if err != nil {
		return nil, werr.Wrapf(err, "reading the vault version behind the account manifest")
	}

	switch {
	case found && owner.OnChain():
		return s.currentVersion(ctx, owner)
	case found && owner.HeldAsVault():
		return nil, werr.Wrapf(
			errorz.VaultStateInvalid,
			"the vault behind the account manifest is %s, not accepted",
			firstVersionState(owner),
		)
	default:
		return nil, werr.Wrapf(errorz.VaultNotFound, "the account manifest names a vault this signer does not hold")
	}
}

// currentVersion admits a new account only under the vault's current final
// version, at any depth (vault.AdmitsKeyGeneration). An account under an
// earlier version of the vault — the first version of a vault this signer
// joined later included, one it never took part in — would get its key from
// holders the vault no longer has.
//
// Nor does a vault this signer no longer holds a seat in, or a version whose
// roster names a participant this signer knows was removed from the vault:
// the key generation would be refused before it ran, and the account would
// hold the vault's one key-generation slot until then.
//
// The reads -- the current final version, the node's seat, the removed
// participants -- take no lock on the vault row. The vault row must be the
// first lock of any unit that takes it, and admission's unit takes the
// settings row lock first (admitLocked); locking the vault here would put it
// second. Nor does the account insert wait on the vault row: the vault row
// lock holds back a delete of the row or a change of its key, not the key
// share lock the insert's foreign key takes, so a unit that holds the vault
// row and then waits on the settings row never waits on this admission in
// turn. A
// version that becomes final between these reads and the commit therefore
// leaves an account admitted under a version that is no longer current; its
// key generation is then refused when the session that runs it is admitted,
// which judges the vault again, so nothing is generated under it.
//
// Every such version is on the chain, so all of them are refused with one
// answer, naming the version rather than passing for a hash this signer does
// not hold, and saying nothing about which of the reasons it was -- but for a
// vault this signer holds no seat in, which also carries
// errorz.VaultNotParticipant. The reads run in the admission's own unit.
func (s *Lifecycle) currentVersion(ctx context.Context, owner vault.Version) (*vault.Version, error) {
	refused := werr.Wrapf(
		errorz.VaultStateInvalid,
		"the account names a vault version that is not this signer's current one",
	)

	current, isCurrent, err := s.vaults.CurrentFinal(ctx, owner.VaultID)
	if err != nil {
		return nil, werr.Wrapf(err, "reading the current version of the vault behind the account manifest")
	}

	if !vault.AdmitsKeyGeneration(current, isCurrent, owner.VaultHash) {
		return nil, refused
	}

	membership, held, err := s.vaults.Membership(ctx, owner.VaultID)
	if err != nil {
		return nil, werr.Wrapf(err, "reading this signer's seat in the vault behind the account manifest")
	}

	if !held || membership != vault.MembershipMember {
		// The same refusal, and the one reason it says apart: this signer
		// holds no seat in the vault, which the node answers as such.
		return nil, werr.Wrapf(errors.Join(errorz.VaultNotParticipant, refused),
			"this signer holds no seat in the vault behind the account manifest")
	}

	removed, err := s.vaults.RemovedParticipants(ctx, owner.VaultID)
	if err != nil {
		return nil, werr.Wrapf(err, "reading the participants removed from the vault behind the account manifest")
	}

	roster := make([]ids.SignerID, len(owner.Manifest.Participants))
	for index, participant := range owner.Manifest.Participants {
		roster[index] = ids.SignerID(participant.SignerID)
	}

	if _, named := vault.FirstRemoved(roster, removed); named {
		return nil, refused
	}

	return &owner, nil
}

// firstVersionState names the vault state a first version that is not on the
// chain was read from, in the word the vault row uses: VersionZero reads an
// invited vault as pending, an expired one as expired_only and a rejected one
// as withdrawn by rejection. A first version in a state the package does not
// declare keeps its version status.
func firstVersionState(first vault.Version) string {
	cause, withdrawn := first.WithdrawalCause.Get()

	switch {
	case first.Status == vault.VersionStatusPending:
		return string(vault.StateInvited)
	case first.Status == vault.VersionStatusExpiredOnly:
		return string(vault.StateExpired)
	case withdrawn && cause == vault.WithdrawalCauseRejected:
		return string(vault.StateRejected)
	default:
		return string(first.Status)
	}
}

// supportedSuite refuses a suite this build has no ceremony adapter for.
//
// The manifest's own Validate has already pinned the suite to its scheme and
// curve, so the suite alone names the protocol; matching more would let an
// adapter's backend string veto a manifest the suite itself covers.
func (s *Lifecycle) supportedSuite(manifest artifacts.AccountManifest) error {
	for _, descriptor := range s.descriptors.Descriptors() {
		if descriptor.Suite == manifest.Suite {
			return nil
		}
	}

	return werr.Wrapf(
		errorz.AccountSuiteUnsupported,
		"suite %s has no ceremony adapter in this build",
		manifest.Suite,
	)
}

// commit is the whole admission decision and its write, in ONE transaction
// serialised on the settings singleton's row lock.
//
// The lock is the point. Both remaining gates are read-then-insert — the
// ceiling counts accounts, the vault rule counts the vault's unfinished ones —
// and two admissions that each read before either wrote would both pass a
// ceiling with one slot left, or both open a key generation on one vault. The
// singleton is the one row every admission touches, so taking it first is what
// makes the pair of gates a serialization instead of two snapshots that agreed
// separately. The database still backstops both with
// accounts_one_provisioning_per_vault_key; that index is the proof this
// function's reasoning is not the only thing holding the rule.
//
// A refusal rolls this transaction back, so its audit event is appended
// afterwards in its own — an admission that was refused must still leave its
// evidence, and folding the append into the refused admission would tie the
// record of the refusal to a transaction that never commits. That append is
// the caller's step (RecordAdmissionRefusal), because the transaction this
// function joins may be a wider one the caller opened.
func (s *Lifecycle) commit(
	ctx context.Context,
	owner *vault.Version,
	manifest artifacts.AccountManifest,
) (*account.Account, error) {
	now := s.now()

	admitted, err := account.NewAccount(owner.VaultID, manifest, now)
	if err != nil {
		// Unreachable for a manifest that passed Validate; the family is
		// derived from the same vocabulary the gate above read.
		return nil, werr.Wrapf(
			errors.Join(errorz.AccountAddressFormatUnsupported, account.ErrManifestFamilyUnknown),
			"deriving the account's chain family",
		)
	}

	// KeyEpoch is uint64 in the artifact and int64 in the column, and
	// AccountManifest.Validate does NOT bound it -- the bound is Admit's own,
	// taken above before anything reads this manifest, so the cast here cannot
	// wrap a hostile epoch into a negative one.
	epoch, err := account.NewEpoch(admitted.AccountID, int64(manifest.KeyEpoch), now)
	if err != nil {
		return nil, werr.Wrapf(err, "opening the account's key epoch")
	}

	var persisted *account.Account

	err = s.manager.Do(ctx, func(ctx context.Context) error {
		var admitErr error
		persisted, admitErr = s.admitLocked(ctx, owner, manifest, admitted, epoch)

		return admitErr
	})
	if err != nil {
		return nil, werr.Wrapf(err, "committing the admission")
	}

	return persisted, nil
}

// admitLocked is the body of the admission transaction: the lock, the
// convergence the lock makes decidable, the two gates it makes meaningful, the
// write and its evidence.
//
// The order of the first two is the whole point, and it is the order Admit's
// own contract states. The lock is taken FIRST, so every decision below is
// made from the one view it fixes. Convergence is decided SECOND, before any
// gate: two announcements of the same manifest both miss the fast-path read
// outside this transaction, and the loser arrives here after the winner
// committed — into a ceiling the winner just filled and a vault the winner's
// own account now occupies. Gated first, it would answer
// signer.max_accounts_reached or vault.account_in_progress for an account this
// signer holds and the caller asked about, which is neither true nor what the
// repository answers a duplicate insert (postgres.AccountRepo.Create converges
// on the stored row).
//
// The gates decide whether a NEW account may exist. This one already does.
func (s *Lifecycle) admitLocked(
	ctx context.Context,
	owner *vault.Version,
	manifest artifacts.AccountManifest,
	admitted *account.Account,
	epoch *account.Epoch,
) (*account.Account, error) {
	settings, hasSettings, err := s.settings.GetLockBySingleton(ctx)
	if err != nil {
		return nil, werr.Wrapf(err, "reading the signer settings")
	}

	existing, found, err := s.accounts.GetByAccountID(ctx, admitted.AccountID)
	if err != nil {
		return nil, werr.Wrapf(err, "reading the stored account")
	}

	if found {
		return converge(existing, manifest)
	}

	err = s.noCertificateHeld(ctx, admitted.AccountID)
	if err != nil {
		return nil, err
	}

	if !hasSettings {
		// The manager has never named this signer, so no ceiling exists to
		// admit against. Refused rather than defaulted: a ceiling nobody set
		// is not a ceiling of any particular size.
		return nil, werr.Wrapf(errorz.SignerNotFound, "this signer has no settings row to admit an account under")
	}

	err = s.underCeiling(ctx, settings.MaxAccounts)
	if err != nil {
		return nil, err
	}

	err = s.vaultIsFree(ctx, owner)
	if err != nil {
		return nil, err
	}

	return s.write(ctx, manifest, admitted, epoch)
}

// write inserts the account with its first epoch, records the admission, and
// answers with the row as stored.
//
// The audit event is appended only for a row this call actually inserted. The
// convergence above catches every repeat this signer can see, and the read-back
// below catches the one it cannot -- a duplicate that committed between the
// two -- by converging on the stored row; either way the chain grows once per
// account, not once per announcement.
func (s *Lifecycle) write(
	ctx context.Context,
	manifest artifacts.AccountManifest,
	admitted *account.Account,
	epoch *account.Epoch,
) (*account.Account, error) {
	inserted, vaultHeld, err := s.accounts.Create(ctx, admitted, epoch)
	if err != nil {
		return nil, werr.Wrapf(err, "inserting the account")
	}

	if vaultHeld {
		// The vault's unique index refused the insert: another account of this
		// vault has not finished its key generation. The gate in front of the
		// insert reads the same fact; this is the answer when that read was
		// stale. The unit ends with the refusal.
		return nil, werr.Wrapf(
			errorz.VaultAccountInProgress,
			"vault %s already has an unfinished account",
			admitted.VaultID,
		)
	}

	if inserted {
		subject := audit.AccountInVault(admitted.VaultID, admitted.AccountID)
		_, appendErr := s.auditor.Append(
			ctx,
			subject,
			audit.EventTypeAccountCreated,
			manifest.Hash(),
			admitted.CreatedAt,
		)
		if appendErr != nil {
			return nil, werr.Wrapf(appendErr, "recording the admitted account")
		}
	}

	persisted, found, err := s.accounts.GetByAccountID(ctx, admitted.AccountID)
	if err != nil {
		return nil, werr.Wrapf(err, "reading back the admitted account")
	}

	if !found {
		return nil, werr.Wrapf(errorz.StorageFailure, "the admitted account stored no row")
	}

	if !inserted && !persisted.SameImmutableInput(admitted) {
		// The id was taken between the convergence read and the insert, by an
		// account with other immutable input: the id and the manifest hash
		// bound to it are the only axes the insert can conflict on.
		return nil, werr.Wrapf(
			errorz.AccountImmutableMismatch,
			"account id was reused with different immutable input",
		)
	}

	return persisted, nil
}

// noCertificateHeld refuses a key generation for an account of which the
// node stores a certificate. Such an account exists elsewhere or existed
// here, so a manifest of it at key epoch 0 is not a key generation, and the
// row a generation would leave behind would stand in the way of the account's
// own rows. It is refused as a manifest that cannot be admitted, with no
// evidence: it is not a decision about the ceiling or the vault.
func (s *Lifecycle) noCertificateHeld(ctx context.Context, accountID ids.AccountID) error {
	held, err := s.accounts.HasCertificate(ctx, accountID)
	if err != nil {
		return werr.Wrapf(err, "reading the account's certificates")
	}

	if !held {
		return nil
	}

	return werr.Wrapf(errorz.AccountManifestInvalid, "the node holds a certificate of the account")
}

// underCeiling enforces the manager's account ceiling against the settings
// admitLocked read under the row lock.
//
// The settings value is passed in rather than read here, and that is what
// makes the lock the serialisation point for the whole body: the ceiling, the
// convergence read and the count all come from one view, or two admissions
// racing for the last slot both find room.
func (s *Lifecycle) underCeiling(ctx context.Context, maxAccounts int) error {
	count, err := s.accounts.CountNonterminal(ctx)
	if err != nil {
		return werr.Wrapf(err, "counting the nonterminal accounts")
	}

	if count < int64(maxAccounts) {
		return nil
	}

	return werr.Wrapf(
		errorz.SignerMaxAccountsReached,
		"ceiling %d reached at %d accounts",
		maxAccounts,
		count,
	)
}

// vaultIsFree enforces one key generation per vault at a time.
// An account that reached ACTIVE or FAILED is finished with the roster
// and does not hold it; only an unfinished one does.
func (s *Lifecycle) vaultIsFree(ctx context.Context, owner *vault.Version) error {
	unfinished, err := s.accounts.CountUnfinishedByVault(ctx, owner.VaultID)
	if err != nil {
		return werr.Wrapf(err, "counting the vault's unfinished accounts")
	}

	if unfinished == 0 {
		return nil
	}

	return werr.Wrapf(
		errorz.VaultAccountInProgress,
		"vault %s already has %d unfinished account(s)",
		owner.VaultID,
		unfinished,
	)
}

// RecordAdmissionRefusal appends the evidence of a refused admission, in its
// own transaction, and returns the refusal.
//
// It is called AFTER the caller's transaction has ended, and that is the whole
// point of its being separate: a refusal rolls its transaction back, so an
// append made inside one leaves nothing behind.
//
// The typed refusal outranks any audit fault — a caller learns WHY it was
// refused even when the chain could not be written — and both travel, so
// errors.Is still finds each. A failure that is not one of the two recordable
// refusals is returned untouched: a storage fault, an attempt conflict or a
// remint the Hub is not entitled to is not a decision the ADMISSION made, and
// has nothing to record here. owner is nil for a refusal taken before the
// vault was resolved, and there is then no subject to file evidence under.
func (s *Lifecycle) RecordAdmissionRefusal(
	ctx context.Context,
	owner *vault.Version,
	manifest artifacts.AccountManifest,
	cause error,
) error {
	event, recordable := refusalEvent(cause)
	if !recordable || owner == nil {
		return werr.Wrapf(cause, "admitting the account")
	}

	auditErr := s.manager.Do(ctx, func(ctx context.Context) error {
		// No account exists to name — the refusal is what stopped one being
		// born — so the vault the admission targeted is the whole subject.
		subject := audit.VaultSubject(owner.VaultID)
		_, appendErr := s.auditor.Append(ctx, subject, event, manifest.Hash(), s.now())
		if appendErr != nil {
			return werr.Wrapf(appendErr, "recording the refused admission")
		}

		return nil
	})
	if auditErr != nil {
		return werr.Wrapf(errors.Join(cause, auditErr), "admitting the account")
	}

	return werr.Wrapf(cause, "admitting the account")
}

// refusalEvent maps an admission refusal onto the audit event that records it,
// and reports whether there is one. The set is closed: a refusal without an
// event of its own is not recorded rather than recorded under a neighbour's
// type, which would put a claim in the chain that nothing made.
func refusalEvent(cause error) (audit.EventType, bool) {
	switch {
	case errors.Is(cause, errorz.SignerMaxAccountsReached):
		return audit.EventTypeAccountRefusedMaxAccounts, true
	case errors.Is(cause, errorz.VaultAccountInProgress):
		return audit.EventTypeAccountRefusedInProgress, true
	default:
		return "", false
	}
}
