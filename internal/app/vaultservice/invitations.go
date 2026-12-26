package vaultservice

import (
	"context"
	"errors"
	"time"

	"github.com/gokern/null"
	"github.com/gokern/paging"
	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/backup"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/view"
)

// InvitationStore is the managers' list of invitations, the node's memory of
// a vault and the managers' decisions on later versions -- their acceptance
// or rejection, their revocation of an acceptance and their confirmation of
// a version that removes this node -- as the API process reads and writes
// them. The list's shown state is the storage's one rule; the memory is read
// in the caller's consistent read, or under the vault lock by a decision. A
// decision is written only after the vault lock, in the decision's own
// transaction.
type InvitationStore interface {
	SelectInvitations(
		ctx context.Context, pager paging.PagerSQL, query vault.InvitationQuery,
	) ([]vault.InvitationRow, error)
	CountInvitations(ctx context.Context, query vault.InvitationQuery) (int64, error)
	LoadMemory(ctx context.Context, vaultID ids.VaultID) (vault.Memory, error)
	GetInvitation(ctx context.Context, id ids.InvitationID) (vault.Invitation, bool, error)
	SetManagerDecision(ctx context.Context, inv vault.Invitation) (int64, error)
	SetRevocation(ctx context.Context, inv vault.Invitation) (int64, error)
	InsertRemovalRecord(ctx context.Context, vaultID ids.VaultID, rec vault.RemovalRecord) (bool, error)
	AddKnown(ctx context.Context, vaultID ids.VaultID, p []vault.KnownParticipant, changedAt time.Time) error
}

// VaultAccounts is the accounts of a vault that can still sign or are being
// created: the ones a later version could leave unable to sign.
type VaultAccounts interface {
	SelectByVaultID(ctx context.Context, vaultID ids.VaultID) ([]*account.Account, error)
}

// invitationListSpec is the invitation list's paging: the vault list's sizes,
// ordered by when an invitation arrived or by its deadline, newest first by
// default.
var invitationListSpec = paging.NewSpec(
	paging.Rules[vault.OrderBy]{
		DefaultLimit: defaultLimit,
		MaxLimit:     maxLimit,
		DefaultOrder: vault.OrderByReceivedAt,
		AllowedOrder: []vault.OrderBy{vault.OrderByReceivedAt, vault.OrderByExpiresAt},
	},
	func(field, allowed string) error {
		return werr.Wrapf(errorz.VaultSortInvalid, "invitation sort field %q is invalid; allowed: %s", field, allowed)
	},
)

// lookupLimit is the page an invitation is looked up by its id in: the id of
// a first version's invitation is its vault's id, a later version's is minted
// on its own, so two lines can carry one id only by a collision, and the
// later version's is the one looked up first.
const lookupLimit = 2

// ListInvitations serves the managers' list of invitations: the first
// versions of vaults and the later versions' invitations in one ordered,
// paged and counted list, filtered by the shown state before the page and the
// count. Owners only.
//
// The page, the total and everything shown about each line come from one
// consistent read: each vault's memory is read once per page, and so are its
// accounts and its backup facts. A line the node cannot show in full (its
// memory incomplete, the accounts at risk not computable) fails the read
// rather than showing less. A line carries the whole at-risk list, as the
// hash it shows needs it.
func (s *Service) ListInvitations(
	ctx context.Context,
	principal auth.Principal,
	dto ListDTO,
) (ListInvitationsResp, error) {
	err := s.authorizeInvitationRead(ctx, principal)
	if err != nil {
		return ListInvitationsResp{}, err
	}

	shown, err := s.domainMapper.ToShownFilter(dto.Filter)
	if err != nil {
		return ListInvitationsResp{}, werr.Wrapf(err, "reading the invitation filter")
	}

	pager, err := invitationListSpec.Build(paging.Pagination(dto.Pagination))
	if err != nil {
		return ListInvitationsResp{}, werr.Wrapf(err, "validating invitation pagination")
	}

	self, err := s.self(ctx)
	if err != nil {
		return ListInvitationsResp{}, err
	}

	query := vault.InvitationQuery{
		Shown: shown, InvitationID: null.Null[ids.InvitationID]{}, VaultID: null.Null[ids.VaultID]{},
		Kind: null.Null[vault.InvitationKind]{}, Now: s.now(),
	}

	var (
		items []view.InvitationView
		total int64
	)

	err = s.manager.DoConsistentRead(ctx, func(ctx context.Context) error {
		rows, selectErr := s.invitations.SelectInvitations(ctx, pager.ToPagerSQL(), query)
		if selectErr != nil {
			return werr.Wrapf(selectErr, "listing invitations")
		}

		total, selectErr = s.invitations.CountInvitations(ctx, query)
		if selectErr != nil {
			return werr.Wrapf(selectErr, "counting invitations")
		}

		items, selectErr = newInvitationReader(s, null.From(self.SignerID)).views(ctx, rows)

		return selectErr
	})
	if err != nil {
		return ListInvitationsResp{}, werr.Wrapf(err, "reading the invitation page")
	}

	return ListInvitationsResp{Items: items, Pager: pager.ToPagerParams(), Total: int(total)}, nil
}

// FindInvitation serves one invitation by its id: a later version's
// invitation first, then the invitation to a vault's first version, whose id
// is the vault's. A vault this node is only joining is no invitation of its
// own, and an invitation whose vault or version is gone is not found. Owners
// only.
func (s *Service) FindInvitation(
	ctx context.Context,
	principal auth.Principal,
	invitationID ids.InvitationID,
) (InvitationResp, error) {
	err := s.authorizeInvitationRead(ctx, principal)
	if err != nil {
		return InvitationResp{}, err
	}

	self, err := s.self(ctx)
	if err != nil {
		return InvitationResp{}, err
	}

	return s.readInvitation(ctx, invitationID, null.Null[vault.InvitationKind]{}, null.From(self.SignerID))
}

// readInvitation reads one invitation by its id, of one kind when kind is
// set, in one consistent read. self is this node's signer id, read before;
// only a read of a first version may go without it.
func (s *Service) readInvitation(
	ctx context.Context,
	invitationID ids.InvitationID,
	kind null.Null[vault.InvitationKind],
	self null.Null[ids.SignerID],
) (InvitationResp, error) {
	var item view.InvitationView

	err := s.manager.DoConsistentRead(ctx, func(ctx context.Context) error {
		var lookupErr error

		item, lookupErr = s.lookupInvitation(ctx, invitationID, kind, newInvitationReader(s, self))

		return lookupErr
	})
	if err != nil {
		return InvitationResp{}, werr.Wrapf(err, "reading the invitation")
	}

	return InvitationResp{Item: item}, nil
}

// lookupInvitation reads one invitation by its id, of one kind when kind is
// set, in the caller's unit, with the reader of that unit.
func (s *Service) lookupInvitation(
	ctx context.Context,
	invitationID ids.InvitationID,
	kind null.Null[vault.InvitationKind],
	reader *invitationReader,
) (view.InvitationView, error) {
	pager, err := invitationListSpec.Build(paging.Pagination{SortBy: "", Limit: lookupLimit, Page: 1})
	if err != nil {
		return view.InvitationView{}, werr.Wrapf(err, "building the invitation lookup")
	}

	query := vault.InvitationQuery{
		Shown: nil, InvitationID: null.From(invitationID), VaultID: null.Null[ids.VaultID]{}, Kind: kind,
		Now: s.now(),
	}

	rows, err := s.invitations.SelectInvitations(ctx, pager.ToPagerSQL(), query)
	if err != nil {
		return view.InvitationView{}, werr.Wrapf(err, "looking the invitation up")
	}

	row, found := laterFirst(rows)
	if !found {
		return view.InvitationView{}, werr.Wrapf(errorz.InvitationNotFound,
			"this signer has no invitation with that identifier")
	}

	views, err := reader.views(ctx, []vault.InvitationRow{row})
	if err != nil {
		return view.InvitationView{}, err
	}

	return views[0], nil
}

// laterFirst picks the line a lookup by id answers with: a later version's
// invitation before a first version's.
func laterFirst(rows []vault.InvitationRow) (vault.InvitationRow, bool) {
	for _, row := range rows {
		if row.Kind == vault.InvitationKindReplacement {
			return row, true
		}
	}

	if len(rows) == 0 {
		var none vault.InvitationRow

		return none, false
	}

	return rows[0], true
}

// invitationReader shows the lines of one consistent read or unit, reading
// each vault's memory, accounts and backup facts once, and computing each
// version's at-risk list once.
type invitationReader struct {
	service  *Service
	self     null.Null[ids.SignerID]
	memories map[ids.VaultID]vault.Memory
	accounts map[ids.VaultID][]*account.Account
	facts    map[ids.VaultID]vaultFacts
	lists    map[string][]vault.AtRisk
}

// vaultFacts is what the backup tables hold of one vault (BackupFacts).
type vaultFacts struct {
	rounds []backup.ConfirmedRound
	held   backup.HeldIssues
}

// newInvitationReader is a reader for one consistent read or unit. self is
// this node's signer id, read before the read or the unit opened; a reader
// without it shows first versions only, and refuses to compute an at-risk
// list.
func newInvitationReader(s *Service, self null.Null[ids.SignerID]) *invitationReader {
	return &invitationReader{
		service: s, self: self, memories: map[ids.VaultID]vault.Memory{},
		accounts: map[ids.VaultID][]*account.Account{}, facts: map[ids.VaultID]vaultFacts{},
		lists: map[string][]vault.AtRisk{},
	}
}

func (r *invitationReader) views(ctx context.Context, rows []vault.InvitationRow) ([]view.InvitationView, error) {
	items := make([]view.InvitationView, 0, len(rows))

	for _, row := range rows {
		item, err := r.view(ctx, row)
		if err != nil {
			return nil, err
		}

		items = append(items, item)
	}

	return items, nil
}

// view shows one line. A first version needs the vault row alone; a later
// version also what the node computes now: the at-risk list of the vault's
// accounts under it and the participants its managers' own decisions
// removed.
func (r *invitationReader) view(ctx context.Context, row vault.InvitationRow) (view.InvitationView, error) {
	memory, err := r.memory(ctx, row.VaultID)
	if err != nil {
		return view.InvitationView{}, err
	}

	detail, err := memory.InvitationDetail(row)
	if err != nil {
		return view.InvitationView{}, werr.Wrapf(errors.Join(errorz.BackendFailure, err), "placing the invitation")
	}

	facts := view.InvitationFactsInput{AccountsAtRisk: nil, RemovedByAcceptances: nil}

	if row.Kind != vault.InvitationKindReplacement {
		return view.ToInvitationView(detail, facts), nil
	}

	facts.RemovedByAcceptances, err = memory.RemovedByAcceptances()
	if err != nil {
		return view.InvitationView{}, werr.Wrapf(errors.Join(errorz.BackendFailure, err),
			"reading what the managers' decisions removed")
	}

	facts.AccountsAtRisk, err = r.accountsAtRisk(ctx, memory, detail.Manifest)
	if err != nil {
		return view.InvitationView{}, err
	}

	return view.ToInvitationView(detail, facts), nil
}

func (r *invitationReader) memory(ctx context.Context, vaultID ids.VaultID) (vault.Memory, error) {
	if memory, read := r.memories[vaultID]; read {
		return memory, nil
	}

	memory, err := r.service.invitations.LoadMemory(ctx, vaultID)
	if err != nil {
		return vault.Memory{}, werr.Wrapf(err, "reading the vault of an invitation")
	}

	r.memories[vaultID] = memory

	return memory, nil
}

// accountsAtRisk is the at-risk list of the vault's accounts if proposed
// became the vault's final version: the accounts that would lose signing
// (accountsLosingSigning) and those that would lose restorability
// (accountsLosingRestorability), built by vault.AccountsAtRisk, the one
// builder of the list that is shown and hashed. Every fact comes from the
// node's own rows, read in the caller's consistent read or unit; any of them
// that cannot be read or does not fit the node's memory fails the call, so
// the list is never shorter than the facts make it.
//
// The list is computed once per version and reader: a unit that judged an
// acceptance and then shows its answer computes it once. The memory's
// versions are indexed by hash once per computation.
func (r *invitationReader) accountsAtRisk(
	ctx context.Context, memory vault.Memory, proposed artifacts.VaultManifest,
) ([]vault.AtRisk, error) {
	key := memory.Vault.VaultID.String() + " " + proposed.Hash()
	if list, computed := r.lists[key]; computed {
		return list, nil
	}

	held, err := r.heldAccounts(ctx, memory.Vault.VaultID)
	if err != nil {
		return nil, err
	}

	manifests := memory.Manifests()

	signing, err := accountsLosingSigning(manifests, memory.Removed, held, proposed)
	if err != nil {
		return nil, err
	}

	restorability, err := r.accountsLosingRestorability(ctx, memory, manifests, held, proposed)
	if err != nil {
		return nil, err
	}

	list := vault.AccountsAtRisk(signing, restorability)
	r.lists[key] = list

	return list, nil
}

// heldAccounts is the vault's accounts the node holds, read once per vault.
func (r *invitationReader) heldAccounts(ctx context.Context, vaultID ids.VaultID) ([]*account.Account, error) {
	held, read := r.accounts[vaultID]
	if read {
		return held, nil
	}

	held, err := r.service.accounts.SelectByVaultID(ctx, vaultID)
	if err != nil {
		return nil, werr.Wrapf(err, "reading the vault's accounts")
	}

	r.accounts[vaultID] = held

	return held, nil
}

// backupFacts is the vault's backup facts, read once per vault.
func (r *invitationReader) backupFacts(ctx context.Context, vaultID ids.VaultID) (vaultFacts, error) {
	facts, read := r.facts[vaultID]
	if read {
		return facts, nil
	}

	self, known := r.self.Get()
	if !known {
		return vaultFacts{}, werr.Wrapf(errorz.BackendFailure, "this signer's id was not read before the read")
	}

	rounds, err := r.service.backups.ConfirmedRounds(ctx, vaultID)
	if err != nil {
		return vaultFacts{}, werr.Wrapf(err, "reading the vault's confirmed backup rounds")
	}

	held, err := r.service.backups.HeldIssues(ctx, vaultID, self)
	if err != nil {
		return vaultFacts{}, werr.Wrapf(err, "reading the recovery key issues the vault's holders hold")
	}

	facts = vaultFacts{rounds: rounds, held: held}
	r.facts[vaultID] = facts

	return facts, nil
}

// accountsLosingSigning names the vault's accounts that the proposal would
// leave unable to sign, each judged under the version its manifest names by
// hash. An account whose version the memory does not hold fails the read: an
// empty answer would read as "no account at risk".
func accountsLosingSigning(
	manifests map[string]artifacts.VaultManifest, removed []vault.RemovedParticipant, held []*account.Account,
	proposed artifacts.VaultManifest,
) ([]ids.AccountID, error) {
	versions := make([]vault.AccountVersion, 0, len(held))

	for _, stored := range held {
		version, ok := manifests[stored.Manifest.VaultHash]
		if !ok {
			return nil, werr.Wrapf(errors.Join(errorz.BackendFailure, vault.ErrIncompleteMemory),
				"the vault version of account %s is not stored", stored.AccountID)
		}

		versions = append(versions, vault.AccountVersion{AccountID: stored.AccountID, Version: version})
	}

	losing, err := vault.AccountsLosingSigning(versions, proposed, removed)
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.BackendFailure, err), "naming the accounts that would lose signing")
	}

	return losing, nil
}

// accountsLosingRestorability names the vault's accounts a seat of which no
// backup copy the node holds could restore if proposed became the vault's
// final version (backup.AccountsLosingRestorability). The accounts judged
// are the ones the node holds and the ones it knows only from the rounds it
// confirmed; every account is judged with all of its confirmed rounds, and
// no account is ever left out of the judgement:
//
//   - an account the node holds is judged under the version its manifest
//     names; a version the memory does not hold fails the call, as for
//     signing;
//   - an account the node does not hold is judged under the version of the
//     certificate it would take as current (account.CurrentOf) among the
//     certificates its confirmed rounds ran under. Each certificate's file
//     must decode, be the certificate its rounds name by hash and name the
//     account, and its version must lie on the node's chain: a round stored
//     without its file, a file that fails any of these, and two different
//     certificates at one key epoch fail the call. No certificate is
//     verified again: each was verified as final on the node's chain when
//     its round started;
//   - a round whose version the memory does not hold fails the call; one
//     whose version is not a final version of the chain fails it too (the
//     core refuses it). A round that ran under a final version later than
//     the one proposed follows is not counted: it says nothing of what
//     proposed keeps, and counting fewer rounds can only list more accounts;
//   - when proposed follows no final version of the node's chain, so that it
//     can never be in force for the node, every account is listed;
//   - any error the core returns fails the call.
//
// A vault with no such account lists none without consulting the core.
func (r *invitationReader) accountsLosingRestorability(
	ctx context.Context, memory vault.Memory, manifests map[string]artifacts.VaultManifest,
	held []*account.Account, proposed artifacts.VaultManifest,
) ([]ids.AccountID, error) {
	facts, err := r.backupFacts(ctx, memory.Vault.VaultID)
	if err != nil {
		return nil, err
	}

	chain, later, follows := chainBefore(memory, proposed)

	accounts, err := restorabilityAccounts(memory, manifests, held, facts.rounds, later)
	if err != nil {
		return nil, err
	}

	losing := make([]ids.AccountID, 0, len(accounts))

	if len(accounts) == 0 || !follows {
		for _, judged := range accounts {
			losing = append(losing, judged.AccountID)
		}

		return losing, nil
	}

	losing, err = backup.AccountsLosingRestorability(accounts, chain, proposed, facts.held)
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.BackendFailure, err),
			"naming the accounts that would lose restorability")
	}

	return losing, nil
}

// chainBefore is the node's chain of final versions up to the one proposed
// follows, and the hashes of the final versions after that one. follows is
// false when proposed follows no version of the chain.
func chainBefore(
	memory vault.Memory, proposed artifacts.VaultManifest,
) ([]artifacts.VaultManifest, map[string]struct{}, bool) {
	for index, final := range memory.Chain {
		if final.VaultHash != proposed.PreviousVaultHash || final.Sequence+1 != proposed.Sequence {
			continue
		}

		chain := make([]artifacts.VaultManifest, 0, index+1)
		for _, version := range memory.Chain[:index+1] {
			chain = append(chain, version.Manifest)
		}

		later := make(map[string]struct{}, len(memory.Chain)-index-1)
		for _, version := range memory.Chain[index+1:] {
			later[version.VaultHash] = struct{}{}
		}

		return chain, later, true
	}

	return nil, nil, false
}

// restorabilityAccounts places every account the restorability judgement
// covers -- the accounts the node holds, then the accounts it knows only
// from its confirmed rounds -- on the versions of the node's memory, with
// the rounds that count for it. later names the final versions whose rounds
// do not count. Each case it refuses is listed on
// accountsLosingRestorability.
func restorabilityAccounts(
	memory vault.Memory, manifests map[string]artifacts.VaultManifest, held []*account.Account,
	rounds []backup.ConfirmedRound, later map[string]struct{},
) ([]backup.RestorabilityAccount, error) {
	roundsOf, order := roundsByAccount(rounds)
	accounts := make([]backup.RestorabilityAccount, 0, len(held)+len(order))
	holds := make(map[ids.AccountID]struct{}, len(held))

	for _, stored := range held {
		judged, err := heldRestorability(manifests, stored, roundsOf[stored.AccountID], later)
		if err != nil {
			return nil, err
		}

		holds[stored.AccountID] = struct{}{}
		accounts = append(accounts, judged)
	}

	for _, accountID := range order {
		if _, owned := holds[accountID]; owned {
			continue
		}

		own, err := certifiedVersion(memory, manifests, accountID, roundsOf[accountID])
		if err != nil {
			return nil, err
		}

		judged, err := restorabilityAccount(manifests, accountID, own, roundsOf[accountID], later)
		if err != nil {
			return nil, err
		}

		accounts = append(accounts, judged)
	}

	return accounts, nil
}

// heldRestorability is an account the node holds, judged under the version
// its manifest names.
func heldRestorability(
	manifests map[string]artifacts.VaultManifest, stored *account.Account, rounds []backup.ConfirmedRound,
	later map[string]struct{},
) (backup.RestorabilityAccount, error) {
	own, ok := manifests[stored.Manifest.VaultHash]
	if !ok {
		return backup.RestorabilityAccount{}, werr.Wrapf(errors.Join(errorz.BackendFailure, vault.ErrIncompleteMemory),
			"the vault version of account %s is not stored", stored.AccountID)
	}

	return restorabilityAccount(manifests, stored.AccountID, own, rounds, later)
}

// roundsByAccount groups the confirmed rounds by account, and names the
// accounts in the order their first round came.
func roundsByAccount(rounds []backup.ConfirmedRound) (map[ids.AccountID][]backup.ConfirmedRound, []ids.AccountID) {
	roundsOf := make(map[ids.AccountID][]backup.ConfirmedRound, len(rounds))
	order := make([]ids.AccountID, 0, len(rounds))

	for _, round := range rounds {
		if _, seen := roundsOf[round.AccountID]; !seen {
			order = append(order, round.AccountID)
		}

		roundsOf[round.AccountID] = append(roundsOf[round.AccountID], round)
	}

	return roundsOf, order
}

// restorabilityAccount is one account judged under its own version with the
// rounds that count for it.
func restorabilityAccount(
	manifests map[string]artifacts.VaultManifest, accountID ids.AccountID, own artifacts.VaultManifest,
	rounds []backup.ConfirmedRound, later map[string]struct{},
) (backup.RestorabilityAccount, error) {
	placed, err := restorableRounds(manifests, rounds, later)
	if err != nil {
		return backup.RestorabilityAccount{}, err
	}

	return backup.RestorabilityAccount{AccountID: accountID, Own: own, Rounds: placed}, nil
}

// restorableRounds places an account's confirmed rounds on the versions they
// ran under, leaving out those that ran under a version in later.
func restorableRounds(
	manifests map[string]artifacts.VaultManifest, rounds []backup.ConfirmedRound, later map[string]struct{},
) ([]backup.RestorableRound, error) {
	placed := make([]backup.RestorableRound, 0, len(rounds))

	for _, round := range rounds {
		version, ok := manifests[round.VaultHash]
		if !ok {
			return nil, werr.Wrapf(errors.Join(errorz.BackendFailure, vault.ErrIncompleteMemory),
				"the vault version backup round %s of account %s ran under is not stored",
				round.RoundID, round.AccountID)
		}

		if _, after := later[round.VaultHash]; after {
			continue
		}

		placed = append(placed, backup.RestorableRound{
			RoundID: round.RoundID, Version: version, Keys: round.Keys, Seats: round.Seats,
		})
	}

	return placed, nil
}

// certifiedVersion is the version an account the node does not hold is
// judged under: the version of the certificate the node would take as
// current (account.CurrentOf) among the certificates its confirmed rounds
// ran under, each placed on the node's chain by its version. rounds is not
// empty. The rounds are grouped by the certificate hash they name, and one
// file of each group is decoded; every round must carry a file. The read
// verifies no certificate: each was verified as final on the node's chain
// when its round started.
func certifiedVersion(
	memory vault.Memory, manifests map[string]artifacts.VaultManifest, accountID ids.AccountID,
	rounds []backup.ConfirmedRound,
) (artifacts.VaultManifest, error) {
	var none artifacts.VaultManifest

	files, err := certificateFiles(accountID, rounds)
	if err != nil {
		return none, err
	}

	states := make([]account.CertifiedState, 0, len(files))
	versions := make(map[string]string, len(files))

	for _, round := range files {
		state, vaultHash, placeErr := placedCertificate(memory, accountID, round)
		if placeErr != nil {
			return none, placeErr
		}

		states = append(states, state)
		versions[state.CertificateHash] = vaultHash
	}

	current, err := account.CurrentOf(states)
	if err != nil {
		return none, werr.Wrapf(errors.Join(errorz.StorageFailure, err),
			"the certificates the confirmed backup rounds of account %s ran under do not order", accountID)
	}

	own, ok := manifests[versions[current.CertificateHash]]
	if !ok {
		return none, werr.Wrapf(errors.Join(errorz.BackendFailure, vault.ErrIncompleteMemory),
			"the vault version account %s is judged under is not stored", accountID)
	}

	return own, nil
}

// certificateFiles is one round of each certificate an account's confirmed
// rounds name by hash, the newest of them, in the order the certificates
// first appear. Every round must carry a certificate file.
func certificateFiles(accountID ids.AccountID, rounds []backup.ConfirmedRound) ([]backup.ConfirmedRound, error) {
	newest := make(map[string]int, len(rounds))
	files := make([]backup.ConfirmedRound, 0, len(rounds))

	for _, round := range rounds {
		if len(round.CertificateFile) == 0 {
			return nil, werr.Wrapf(errorz.StorageFailure,
				"backup round %s of account %s, which this signer does not hold, has no certificate file",
				round.RoundID, accountID)
		}

		index, seen := newest[round.CertificateHash]
		if !seen {
			newest[round.CertificateHash] = len(files)
			files = append(files, round)

			continue
		}

		if round.RoundID.Compare(files[index].RoundID) > 0 {
			files[index] = round
		}
	}

	return files, nil
}

// placedCertificate decodes the certificate file of round and places it on
// the node's chain: it must decode, be the certificate the round names by
// hash and name the account, and its version must lie on the chain. It
// returns the certificate's state and the hash of its version.
//
// The chain is read through memory.ChainIndex, which places nothing while
// the memory has no current final version. A vault with confirmed rounds
// always has one on storage the memory understands: the backup service
// starts and confirms a round only under the node's current final version,
// an accepted or joined vault row keeps its state, its chain never shortens
// and a final version keeps its status (the vault table's transitions and
// the guards of vaults and vault_versions). A memory without one is storage
// the node does not understand, and the read fails rather than list fewer
// accounts.
func placedCertificate(
	memory vault.Memory, accountID ids.AccountID, round backup.ConfirmedRound,
) (account.CertifiedState, string, error) {
	var none account.CertifiedState

	certificate, err := artifacts.DecodeAccountCertificateFile(round.CertificateFile)
	if err != nil {
		return none, "", werr.Wrapf(errorz.StorageFailure,
			"the certificate file of backup round %s of account %s does not decode", round.RoundID, accountID)
	}

	if certificate.Hash() != round.CertificateHash {
		return none, "", werr.Wrapf(errorz.StorageFailure,
			"the certificate file of backup round %s is not the certificate the round ran under", round.RoundID)
	}

	if ids.AccountID(certificate.AccountID) != accountID {
		return none, "", werr.Wrapf(errorz.StorageFailure,
			"the certificate file of backup round %s names another account than %s", round.RoundID, accountID)
	}

	index, onChain := memory.ChainIndex(certificate.VaultHash)
	if !onChain {
		return none, "", werr.Wrapf(errorz.StorageFailure,
			"the certificate of backup round %s of account %s names a vault version off this signer's chain",
			round.RoundID, accountID)
	}

	return account.CertifiedState{
		CertificateHash: round.CertificateHash, KeyEpoch: certificate.KeyEpoch, ChainIndex: index,
	}, certificate.VaultHash, nil
}
