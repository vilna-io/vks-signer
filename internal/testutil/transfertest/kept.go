package transfertest

import (
	"fmt"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/backuptest"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
)

// keptWorld is what the build of a world variant keeps for the test binary:
// every party as its build kept it with the template its database was sealed
// as, the first and current versions and the lineage as canonical bytes, the
// account as a kept account, and the last round id's time. It holds no open
// share, custodian, pool or backend.
type keptWorld struct {
	layout  Layout
	parties []keptNode
	first   []byte
	current []byte
	lineage [][]byte
	account backuptest.KeptAccount
	minted  time.Time
}

// keptNode is one party of a kept world and the template of its database.
type keptNode struct {
	party    backuptest.KeptParty
	template string
}

// ruleNames are the access rules a world is built once for, by name: the
// rules every caller passes. A world of another rule has no name to key it
// by and is built for its test alone.
func ruleNames() map[uintptr]string {
	return map[uintptr]string{
		reflect.ValueOf(backuptest.AnyTwo).Pointer():   "any-two",
		reflect.ValueOf(backuptest.AnyThree).Pointer(): "any-three",
	}
}

// builtWorld is the kept world of the variant, built on first use, or false
// for a rule that is not built once.
func builtWorld(
	t *testing.T, parties int, rule func([]backuptest.Party) accessrule.Rule, layout Layout,
	options ...pgtest.BuildOption,
) (keptWorld, bool) {
	t.Helper()

	ruleName, named := ruleNames()[reflect.ValueOf(rule).Pointer()]
	if !named {
		var none keptWorld

		return none, false
	}

	key := fmt.Sprintf("transfertest.World/%d/%s/%d", parties, ruleName, layout)

	return pgtest.Built(t, key, func(b *pgtest.Build) keptWorld {
		return keepWorld(b, realWorldOf(b, parties, rule, layout))
	}, options...), true
}

// keepWorld is what b keeps of world once it is built.
func keepWorld(b *pgtest.Build, world *World) keptWorld {
	b.Helper()

	kept := keptWorld{
		layout:  world.Layout,
		parties: make([]keptNode, 0, len(world.Parties)),
		first:   world.First.Canonical(),
		current: world.Current.Canonical(),
		lineage: make([][]byte, 0, len(world.lineage)),
		account: backuptest.KeepAccount(b, world.Account, nil),
		minted:  world.minted,
	}

	for _, party := range world.Parties {
		kept.parties = append(kept.parties, keptNode{party: party.Keep(b), template: party.Database.Name})
	}

	for _, entry := range world.lineage {
		kept.lineage = append(kept.lineage, entry.Canonical())
	}

	return kept
}

// open is the kept world reopened for t: every party with a copy of its
// template and handles of t's own, and the account with every party's share
// opened from its own row.
func (k keptWorld) open(t *testing.T) *World {
	t.Helper()

	first, err := artifacts.DecodeVaultManifest(k.first)
	require.NoError(t, err)

	current, err := artifacts.DecodeVaultManifest(k.current)
	require.NoError(t, err)

	parties := make([]*Party, 0, len(k.parties))
	holders := make([]backuptest.Party, 0, len(k.parties))
	stored := make(map[ids.SignerID]postgres.Handle, len(k.parties))

	for _, kept := range k.parties {
		party := partyOn(t, kept.party.Open(t), pgtest.CloneOf(t, kept.template))
		parties = append(parties, party)
		holders = append(holders, party.Party)
		stored[party.ID] = party.Owner
	}

	lineage := make([]artifacts.LineageEntry, 0, len(k.lineage))

	for _, canonical := range k.lineage {
		entry, decodeErr := artifacts.DecodeLineageEntry(canonical)
		require.NoError(t, decodeErr)

		lineage = append(lineage, *entry)
	}

	return &World{
		Layout: k.layout, Parties: parties, First: *first, Current: *current,
		Account: k.account.Open(t, holders, stored), lineage: lineage, mu: sync.Mutex{}, minted: k.minted,
	}
}
