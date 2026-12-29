package backuptest

import (
	"fmt"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/chain/evm"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
)

// Shape is the layouts a node's vault and account are made in.
type Shape int

const (
	// ShapeCurrent is the shape the product makes them in: FirstVersionV2
	// and CertifiedAccount.
	ShapeCurrent Shape = iota + 1
	// ShapeEarlier is the shape an earlier build made them in: FirstVersion
	// and CertifiedAccountV1.
	ShapeEarlier
	// ShapeMixed is a second-layout certificate under a first-layout first
	// version: FirstVersion and CertifiedAccount.
	ShapeMixed
)

// Seat is the node's place in its vault.
type Seat int

const (
	// SeatHolder: the first version is held by the first three parties, the
	// node the second of them, stored with StoreNode.
	SeatHolder Seat = iota + 1
	// SeatNewcomer: the first version is held by the first three parties
	// other than the node, and the node takes the third one's seat in the
	// vault's next version, stored with StoreFinalSuccessor. The node holds
	// no share of the account.
	SeatNewcomer
)

// A node variant's vault has three holders, and a newcomer node is a party
// besides them; the node is parties[selfOfParties].
const (
	holdersOfNode     = 3
	partiesOfNewcomer = holdersOfNode + 1
	selfOfParties     = 1
)

// unsupportedVariant is the refusal of a NodeVariant CertifiedNode cannot
// build.
const unsupportedVariant = "backuptest: no node variant %+v; a variant names a Shape, a Seat and enough parties"

// NodeVariant names one certified node CertifiedNode builds: how many
// parties there are, the node's parties[1] among them, the shape of the
// vault and the account, and the node's seat. The vault's rule is any two of
// its three holders, and the account is an EVM one.
type NodeVariant struct {
	Parties int
	Shape   Shape
	Seat    Seat
}

// Node is one certified node a test owns: every party of its variant
// reopened for the test, the vault's holders among them, the node itself,
// the node's database, the vault's first version, for a newcomer the version
// it joined at, and the account with every holder's share.
type Node struct {
	Parties, Holders []Party
	Self             Party
	// Database is the node's database, a copy of the built one.
	Database *pgtest.Database
	First    artifacts.VaultManifest
	// Joining is the version a newcomer joined the vault at; nil for a
	// holder.
	Joining *artifacts.LineageEntry
	Account Account
}

// CertifiedNode is a node of variant, built once per test binary and
// reopened for t: the parties, the vault and the account are made the first
// time a test asks for the variant, with real ceremonies, and the node's
// database is a sealed template. Every test then gets a copy of that
// database, copies of the parties' master key files and identities, its own
// custodians and backends, and every share opened anew by its holder's
// custodian. Two tests of one variant hold the same identities, vault and
// account, and share no memory and no file.
func CertifiedNode(t *testing.T, variant NodeVariant) Node {
	t.Helper()

	return builtNode(t, variant).open(t)
}

// keptNode is what the build of a node variant keeps for the test binary.
type keptNode struct {
	template string
	parties  []KeptParty
	holders  []ids.SignerID
	self     int
	first    []byte
	joining  []byte
	account  KeptAccount
	seat     Seat
}

// builtNode is the kept node of variant, built on first use.
func builtNode(t *testing.T, variant NodeVariant, options ...pgtest.BuildOption) keptNode {
	t.Helper()

	_, shaped := madeIn(variant.Shape)
	enough := map[Seat]int{SeatHolder: holdersOfNode, SeatNewcomer: partiesOfNewcomer}[variant.Seat]

	if !shaped || enough == 0 || variant.Parties < enough {
		require.FailNow(t, fmt.Sprintf(unsupportedVariant, variant))
	}

	key := fmt.Sprintf("backuptest.CertifiedNode parties=%d shape=%d seat=%d",
		variant.Parties, variant.Shape, variant.Seat)

	return pgtest.Built(t, key, func(b *pgtest.Build) keptNode { return buildNode(b, variant) }, options...)
}

// made is how a Shape makes a vault's first version and certifies its
// account.
type made struct {
	first   func(pgtest.Setup, []Party, accessrule.Rule) artifacts.VaultManifest
	certify func(pgtest.Setup, []Party, artifacts.VaultManifest, chain.Set) Account
}

// madeIn is how shape makes them, or false for no Shape.
func madeIn(shape Shape) (made, bool) {
	switch shape {
	case ShapeCurrent:
		return made{first: FirstVersionV2, certify: CertifiedAccount}, true
	case ShapeEarlier:
		return made{first: FirstVersion, certify: CertifiedAccountV1}, true
	case ShapeMixed:
		return made{first: FirstVersion, certify: CertifiedAccount}, true
	default:
		return made{first: nil, certify: nil}, false
	}
}

// FirstVersion is the first version of a vault parties hold under rule, as
// s makes it: the builder a node of s is built with, so a vault a test makes
// itself has the layout of a built node's vault of s. It fails t for no
// Shape.
func (s Shape) FirstVersion(t pgtest.Setup, parties []Party, rule accessrule.Rule) artifacts.VaultManifest {
	t.Helper()

	return s.made(t).first(t, parties, rule)
}

// Certify is an account parties certify on version under chains, as s
// certifies one: the builder a node of s is built with, so an account a test
// certifies itself has the layout of a built node's account of s. It fails t
// for no Shape.
func (s Shape) Certify(t pgtest.Setup, parties []Party, version artifacts.VaultManifest, chains chain.Set) Account {
	t.Helper()

	return s.made(t).certify(t, parties, version, chains)
}

// made is how s makes a vault and certifies an account, failing t for no
// Shape.
func (s Shape) made(t pgtest.Setup) made {
	t.Helper()

	shaped, ok := madeIn(s)
	if !ok {
		require.FailNow(t, fmt.Sprintf("backuptest: no Shape %d", s))
	}

	return shaped
}

// nodeChains is the set a node's EVM account is certified under.
//
//nolint:exhaustive // the account names one format, so the set carries exactly its family.
func nodeChains() chain.Set { return chain.Set{protocol.FamilyEVM: evm.Family{}} }

func buildNode(b *pgtest.Build, variant NodeVariant) keptNode {
	b.Helper()

	shape, _ := madeIn(variant.Shape)
	parties := NewParties(b, variant.Parties)
	self := parties[selfOfParties]

	holders := parties[:holdersOfNode]
	if variant.Seat == SeatNewcomer {
		others := slices.DeleteFunc(slices.Clone(parties), func(p Party) bool { return p.ID == self.ID })
		holders = others[:holdersOfNode]
	}

	first := shape.first(b, holders, AnyTwo(holders))
	account := shape.certify(b, holders, first, nodeChains())
	database := pgtest.Clone(b)

	var (
		joining  []byte
		unstored = holders
	)

	switch variant.Seat {
	case SeatHolder:
		StoreNode(b, database, self, first, &account)

		unstored = slices.DeleteFunc(slices.Clone(holders), func(p Party) bool { return p.ID == self.ID })
	case SeatNewcomer:
		entry := Successor(b, first, holders[:2], self, holders[2].ID)
		StoreFinalSuccessor(b, database, self, entry)

		joining = entry.Canonical()
	default:
		require.FailNow(b, fmt.Sprintf(unsupportedVariant, variant))
	}

	kept := keptNode{
		template: database.Name,
		parties:  make([]KeptParty, 0, len(parties)),
		holders:  make([]ids.SignerID, 0, len(holders)),
		self:     selfOfParties,
		first:    first.Canonical(),
		joining:  joining,
		account:  KeepAccount(b, account, unstored),
		seat:     variant.Seat,
	}

	for _, party := range parties {
		kept.parties = append(kept.parties, party.Keep(b))
	}

	for _, holder := range holders {
		kept.holders = append(kept.holders, holder.ID)
	}

	return kept
}

// open is the kept node reopened for t.
func (k keptNode) open(t *testing.T) Node {
	t.Helper()

	database := pgtest.CloneOf(t, k.template)

	parties := make([]Party, 0, len(k.parties))
	for _, party := range k.parties {
		parties = append(parties, party.Open(t))
	}

	holders := make([]Party, 0, len(k.holders))
	for _, id := range k.holders {
		holders = append(holders, partyOf(t, parties, id))
	}

	first, err := artifacts.DecodeVaultManifest(k.first)
	require.NoError(t, err)

	self := parties[k.self]
	stored := map[ids.SignerID]postgres.Handle{}

	var joining *artifacts.LineageEntry

	switch k.seat {
	case SeatHolder:
		stored[self.ID] = postgres.NewHandle(database.Owner)
	case SeatNewcomer:
		joining, err = artifacts.DecodeLineageEntry(k.joining)
		require.NoError(t, err)
	default:
		require.FailNow(t, fmt.Sprintf("backuptest: the kept node has no seat %d", k.seat))
	}

	return Node{
		Parties: parties, Holders: holders, Self: self, Database: database,
		First: *first, Joining: joining, Account: k.account.Open(t, holders, stored),
	}
}
