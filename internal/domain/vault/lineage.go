package vault

import (
	"errors"
	"slices"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"
)

// LineageRelation is how a lineage a hub sends stands to the node's chain of
// final versions, compared version by version from the first:
//
//   - equal: the lineage is the chain;
//   - prefix: the lineage is a shorter start of the chain;
//   - extends: the lineage is the chain followed by later versions;
//   - fork: the lineage starts at the node's first version and then differs
//     from the chain;
//   - unanchored: the lineage does not start at the node's first version, or
//     there is nothing to compare.
//
// ENUM(equal, prefix, extends, fork, unanchored)
//
//go:generate go tool go-enum --values
type LineageRelation string

// LineageComparison is the answer of CompareLineage. Extra is set for extends
// only: the entries after the chain's last version, in order. ForkFrom is set
// for fork only: the index of the first entry that differs from the chain,
// at least 1. Both are zero for every other relation.
type LineageComparison struct {
	Relation LineageRelation
	Extra    []artifacts.LineageEntry
	ForkFrom int
}

// CompareLineage places entries against chain, the node's chain of final
// versions with its first version at index 0, by the hash of each entry's
// manifest against the hash the chain stores at the same index. An empty
// chain or an empty lineage is unanchored.
//
// The caller must have verified entries with artifacts.VerifyLineage first:
// the comparison judges nothing but hashes, so an unverified lineage that
// extends the chain proves nothing about the versions it adds.
func CompareLineage(chain []Version, entries []artifacts.LineageEntry) LineageComparison {
	unanchored := LineageComparison{Relation: LineageRelationUnanchored, Extra: nil, ForkFrom: 0}

	if len(chain) == 0 || len(entries) == 0 || entries[0].Manifest.Hash() != chain[0].VaultHash {
		return unanchored
	}

	common := min(len(chain), len(entries))
	for index := 1; index < common; index++ {
		if entries[index].Manifest.Hash() != chain[index].VaultHash {
			return LineageComparison{Relation: LineageRelationFork, Extra: nil, ForkFrom: index}
		}
	}

	switch {
	case len(entries) == len(chain):
		return LineageComparison{Relation: LineageRelationEqual, Extra: nil, ForkFrom: 0}
	case len(entries) < len(chain):
		return LineageComparison{Relation: LineageRelationPrefix, Extra: nil, ForkFrom: 0}
	default:
		return LineageComparison{
			Relation: LineageRelationExtends, Extra: slices.Clone(entries[len(chain):]), ForkFrom: 0,
		}
	}
}

// IsFirstVersion reports whether manifest is of a form a vault's first
// version takes: the first layout, or a created version of the second, which
// names seats. Any other version of the second layout follows a version
// before it. It judges the form alone; whether the manifest is valid stays
// with Validate.
func IsFirstVersion(manifest artifacts.VaultManifest) bool {
	switch manifest.Version {
	case artifacts.VaultManifestVersion1:
		return true
	case artifacts.VaultManifestVersion2:
		return manifest.Change == artifacts.ChangeCreated
	default:
		return false
	}
}

// CheckNewcomerLineage reports whether entries is a lineage a node joining
// the vault may take proposed on: its root is a first version (IsFirstVersion),
// it passes artifacts.VerifyLineage -- which requires every participant's
// acceptance of a root that names seats, so the node, holding no acceptance
// of its own there, verifies them all -- and its last entry is the version
// proposed follows. It verifies the lineage itself, so the caller passes the
// entries as it rebuilt them from storage or received them, and needs to
// have done nothing first; whether the root is the vault's genuine first
// version stays with the caller.
//
// A refusal wraps ErrLineageMismatch and names the check that failed, never
// the content of the lineage.
func CheckNewcomerLineage(entries []artifacts.LineageEntry, proposed artifacts.VaultManifest) error {
	if len(entries) > 0 && !IsFirstVersion(entries[0].Manifest) {
		return werr.Wrapf(ErrLineageMismatch, "the lineage root is not a first version")
	}

	err := artifacts.VerifyLineage(entries)
	if err != nil {
		if refusal, ok := errors.AsType[*artifacts.LineageError](err); ok {
			return werr.Wrapf(ErrLineageMismatch, "the lineage fails its %s check at version %d",
				refusal.Part, refusal.Index)
		}

		return werr.Wrapf(ErrLineageMismatch, "the lineage does not verify")
	}

	if entries[len(entries)-1].Manifest.Hash() != proposed.PreviousVaultHash {
		return werr.Wrapf(ErrLineageMismatch, "the lineage does not end at the version the proposal follows")
	}

	return nil
}

// ChainChange says what one change of a vault's chain did with one version
// for this node:
//
//   - made_final: the version became final, and the chain reaches it;
//   - withdrawn: the version can no longer become final;
//   - conflict_recorded: the version and the node's own final version of its
//     depth were recorded as a conflict, new;
//   - removed_only: the holders the version removed were recorded as
//     removed, and nothing else: the node has no own final version at its
//     depth, or the version forks off the node's chain;
//   - conflict_at_cap: as conflict_recorded, but the vault already holds
//     MaxConflictsPerVault conflicts, so only the removed holders were
//     recorded;
//   - conflict_known: the same conflict was recorded before;
//   - nothing_changed: the version was withdrawn already, or the lineage
//     added nothing to the chain.
//
// ENUM(made_final, withdrawn, conflict_recorded, removed_only, conflict_at_cap, conflict_known, nothing_changed)
type ChainChange string
