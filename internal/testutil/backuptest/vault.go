package backuptest

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
)

// versionWindow is how long a version the fixture makes stays open for
// acceptance after it is made: the longest window the node admits for a
// vault version, less the minute a first version's creation is back-dated
// by. A replacement version's bound is artifacts.RevisionMaxWindowMs; a
// first version has no bound of its own (its manifest only has to expire
// after it is created), so it is held to the same one. A first version's
// window is then exactly that bound and a successor's a minute inside it, so
// a version built once per test binary stays open for the whole run.
const versionWindow = time.Duration(artifacts.RevisionMaxWindowMs)*time.Millisecond - time.Minute

// anyTwo and anyThree are the thresholds of AnyTwo and AnyThree.
const (
	anyTwo   = 2
	anyThree = 3
)

// FirstVersion is a first-layout version of a vault, as an earlier build
// created every vault, held by parties under their real fingerprints and
// governed by rule, for example two of three:
//
//	accessrule.Rule{Optional: []accessrule.SignerID{a, b, c}, Threshold: anyTwo}
//
// The parties must be sorted by signer id, as NewParties returns them.
func FirstVersion(t *testing.T, parties []Party, rule accessrule.Rule) artifacts.VaultManifest {
	t.Helper()

	return makeFirstVersion(t, parties, rule)
}

// makeFirstVersion is FirstVersion for any Setup, a build's included.
func makeFirstVersion(t pgtest.Setup, parties []Party, rule accessrule.Rule) artifacts.VaultManifest {
	t.Helper()

	instant := now(t)
	participants := make([]artifacts.Participant, 0, len(parties))

	for _, party := range parties {
		participants = append(participants, party.participant(""))
	}

	manifest := artifacts.VaultManifest{
		Version:           artifacts.VaultManifestVersion1,
		VaultID:           uuid.Must(uuid.NewV7()),
		Sequence:          0,
		PreviousVaultHash: "",
		Change:            "",
		Participants:      participants,
		AccessRule:        rule,
		CreatedAtUnixMs:   instant.Add(-time.Minute).UnixMilli(),
		ExpiresAtUnixMs:   instant.Add(versionWindow).UnixMilli(),
	}
	require.NoError(t, manifest.Validate())

	for _, party := range parties {
		party.lineages.hold([]artifacts.LineageEntry{{Manifest: manifest, Acceptances: nil}})
	}

	return manifest
}

// FirstVersionV2 is a first version of a new vault in the second manifest
// layout, the shape the product creates a vault in: created, each party on
// a seat of its own, the rule's lists in the order the layout requires, and
// an acceptance by every party. Like FirstVersion it is held by parties
// under their real fingerprints, with the accepted version as the root
// entry of each party's lineages, so a Successor built on it carries a
// lineage that verifies.
//
// The parties must be sorted by signer id, as NewParties returns them.
func FirstVersionV2(t *testing.T, parties []Party, rule accessrule.Rule) artifacts.VaultManifest {
	t.Helper()

	return makeFirstVersionV2(t, parties, rule)
}

// makeFirstVersionV2 is FirstVersionV2 for any Setup, a build's included.
func makeFirstVersionV2(t pgtest.Setup, parties []Party, rule accessrule.Rule) artifacts.VaultManifest {
	t.Helper()

	instant := now(t)
	participants := make([]artifacts.Participant, 0, len(parties))

	for _, party := range parties {
		participants = append(participants, party.participant(artifacts.NewSeat(uuid.Must(uuid.NewV7()))))
	}

	manifest := artifacts.VaultManifest{
		Version:           artifacts.VaultManifestVersion2,
		VaultID:           uuid.Must(uuid.NewV7()),
		Sequence:          0,
		PreviousVaultHash: "",
		Change:            artifacts.ChangeCreated,
		Participants:      participants,
		AccessRule:        rule.Canonicalize(),
		CreatedAtUnixMs:   instant.Add(-time.Minute).UnixMilli(),
		ExpiresAtUnixMs:   instant.Add(versionWindow).UnixMilli(),
	}

	return AcceptFirstVersion(t, parties, manifest)
}

// AcceptFirstVersion has every one of parties accept manifest, a created
// version of the second layout whose participants they are, and hold it as
// FirstVersionV2 holds the version it makes. It is for a test that makes
// the manifest itself, such as a hub's own version of a vault with keys it
// chose.
//
// The parties must be the manifest's participants, sorted by signer id.
func AcceptFirstVersion(t pgtest.Setup, parties []Party, manifest artifacts.VaultManifest) artifacts.VaultManifest {
	t.Helper()

	require.NoError(t, manifest.Validate())

	root := artifacts.LineageEntry{Manifest: manifest, Acceptances: nil}

	for _, party := range parties {
		root.Acceptances = append(root.Acceptances, vaultAcceptance(t, party, manifest.Hash(), now(t).UnixMilli()))
	}

	require.NoError(t, artifacts.VerifyLineage([]artifacts.LineageEntry{root}))

	for _, party := range parties {
		party.lineages.hold([]artifacts.LineageEntry{root})
	}

	return manifest
}

// AnyTwo is the rule under which any two of parties sign, for example two
// of three.
func AnyTwo(parties []Party) accessrule.Rule { return anyOf(parties, anyTwo) }

// AnyThree is the rule under which any three of parties sign, for example
// three of five.
func AnyThree(parties []Party) accessrule.Rule { return anyOf(parties, anyThree) }

// anyOf is the rule under which any threshold of parties sign, every party
// on an optional seat.
func anyOf(parties []Party, threshold int) accessrule.Rule {
	members := make([]accessrule.SignerID, 0, len(parties))
	for _, party := range parties {
		members = append(members, party.ID.UUID())
	}

	return accessrule.Rule{Required: nil, Optional: members, Threshold: threshold}
}
