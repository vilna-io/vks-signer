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

		items, selectErr = newInvitationReader(s).views(ctx, rows)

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

	return s.readInvitation(ctx, invitationID, null.Null[vault.InvitationKind]{})
}

// readInvitation reads one invitation by its id, of one kind when kind is
// set, in one consistent read.
func (s *Service) readInvitation(
	ctx context.Context,
	invitationID ids.InvitationID,
	kind null.Null[vault.InvitationKind],
) (InvitationResp, error) {
	var item view.InvitationView

	err := s.manager.DoConsistentRead(ctx, func(ctx context.Context) error {
		var lookupErr error

		item, lookupErr = s.lookupInvitation(ctx, invitationID, kind, newInvitationReader(s))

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
// each vault's memory and accounts once, and computing each version's at-risk
// list once.
type invitationReader struct {
	service  *Service
	memories map[ids.VaultID]vault.Memory
	accounts map[ids.VaultID][]*account.Account
	lists    map[string][]vault.AtRisk
}

// newInvitationReader is a reader for one consistent read or unit.
func newInvitationReader(s *Service) *invitationReader {
	return &invitationReader{
		service: s, memories: map[ids.VaultID]vault.Memory{},
		accounts: map[ids.VaultID][]*account.Account{}, lists: map[string][]vault.AtRisk{},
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
// (accountsLosingSigning), built by vault.AccountsAtRisk, the one builder of
// the list that is shown and hashed. Every fact comes from the node's own
// rows, read in the caller's consistent read or unit; any of them that cannot
// be read or does not fit the node's memory fails the call, so the list is
// never shorter than the facts make it.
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

	list := vault.AccountsAtRisk(signing)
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
