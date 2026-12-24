package backuptest

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"
)

// versionWindow is how long a version the fixture makes stays open for
// acceptance. It is wide enough for any test to finish inside it and well
// inside the longest window a replacement version may declare.
const versionWindow = 24 * time.Hour

// anyTwo is the threshold of AnyTwo.
const anyTwo = 2

// FirstVersion is a first-layout version of a new vault, held by parties
// under their real fingerprints and governed by rule, for example two of
// three:
//
//	accessrule.Rule{Optional: []accessrule.SignerID{a, b, c}, Threshold: anyTwo}
//
// The parties must be sorted by signer id, as NewParties returns them.
func FirstVersion(t *testing.T, parties []Party, rule accessrule.Rule) artifacts.VaultManifest {
	t.Helper()

	instant := now()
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

// AnyTwo is the rule under which any two of parties sign, for example two
// of three.
func AnyTwo(parties []Party) accessrule.Rule {
	members := make([]accessrule.SignerID, 0, len(parties))
	for _, party := range parties {
		members = append(members, party.ID.UUID())
	}

	return accessrule.Rule{Required: nil, Optional: members, Threshold: anyTwo}
}
