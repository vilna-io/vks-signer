package vaultservice

import (
	"github.com/gokern/null"
	"github.com/gokern/paging"
	"github.com/google/uuid"

	"github.com/vilna-io/vks-signer/internal/view"
)

// Filter carries raw OR state values; an empty slice selects every state. The
// vault list reads them as vault states, the invitation list as the states
// it shows.
type Filter struct {
	States []string
}

// ListDTO is the vault page request.
type ListDTO struct {
	Filter     Filter
	Pagination Pagination
}

// DecideDTO is the manager's verdict on one vault. Both fields are raw: the
// identifier as the uuid the route published, the verdict as the word the
// route fixed, each parsed on this side of the boundary.
//
// The raw uuid here and the typed ids.VaultID on Find are not an
// inconsistency. A DTO carries what an untrusted caller sent and nothing else;
// a bare lookup parameter is the one place this product
// overrides that, because two identifier KINDS must not be interchangeable at
// a service's door (internal/domain/ids/typed_boundaries_test.go). Decide
// reads its identifier out of a struct that also carries an unparsed verdict,
// so the parse of both belongs to the same step.
type DecideDTO struct {
	VaultID  uuid.UUID
	Decision string
}

// AcceptDTO is the managers' acceptance of one invitation: its id as the
// route published it and, for a later version, the confirmations they gave.
// A first version needs no body, and one sent is ignored.
type AcceptDTO struct {
	InvitationID uuid.UUID
	Body         *AcceptBody
}

// AcceptBody is what the managers confirmed with the administrators of the
// other participants before they accept a later version, as they sent it:
// the version's hash, that the fingerprints of every new holder are the ones
// those nodes show, the participants the version removes, and the hash of
// the at-risk list -- the accounts that lose signing or restorability once it
// is in force -- they read. A list or a hash they did not send at all is not
// set; an empty list they sent is set and empty.
type AcceptBody struct {
	VersionHashConfirmed string
	NewHoldersConfirmed  bool
	RemovedConfirmed     null.Null[[]uuid.UUID]
	AtRiskHash           null.Null[string]
}

// RevokeDTO is the managers' revocation of their acceptance of a later
// version: the invitation's id as the route published it, and whether they
// confirmed with the other administrators that a participant did not accept
// the version and will not.
type RevokeDTO struct {
	InvitationID        uuid.UUID
	ParticipantsChecked bool
}

// ConfirmRemovalDTO is the managers' confirmation that this node leaves a
// vault with one version: the vault's id as the route published it and the
// version's hash as they entered it.
type ConfirmRemovalDTO struct {
	VaultID   uuid.UUID
	VaultHash string
}

// OneResp carries no References field: a vault view composes nothing from
// another aggregate — the roster and the rule are the manifest's own, stored
// with the row, and the rest is the node's own memory of the vault.
type OneResp struct {
	Item view.VaultView
}

// FindResp is OneResp under the read's own name.
type FindResp = OneResp

// InvitationResp is one invitation: the managers' list's line with what the
// node stores and computes for it.
type InvitationResp struct {
	Item view.InvitationView
}

// DecideResp answers a decision with the invitation it decided, as the
// managers' list now shows it.
type DecideResp = InvitationResp

// ListInvitationsResp is one page of the managers' invitation list, with the
// resolved page and the total of the filtered list.
type ListInvitationsResp struct {
	Items []view.InvitationView
	Pager paging.PagerParams
	Total int
}

// ListAndCountResp is one page of the collection.
//
// Pager is the RESOLVED page (a limit above the service maximum is clamped, an
// absent sort resolves to the collection's default) and Total counts the whole
// collection; the encoder derives the page count from the two.
type ListAndCountResp struct {
	Items []view.VaultView
	Pager paging.PagerParams
	Total int
}
