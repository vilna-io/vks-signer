package signer

import (
	"regexp"
	"slices"
	"strings"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/support"

	"github.com/vilna-io/vks-signer/internal/domain/pairing"
)

// ProvideAnnouncement composes what every hello says about this build: the
// release mapped from the stamped build version, and the capabilities of the
// chain set this process serves.
func ProvideAnnouncement(version string, chains chain.Set) (pairing.Announcement, error) {
	capabilities, err := announcedCapabilities(chains)
	if err != nil {
		return pairing.Announcement{}, err
	}

	return pairing.Announcement{
		Release:      announcedRelease(version),
		Capabilities: capabilities,
	}, nil
}

// announcedRelease maps the stamped build version onto the release the hello
// announces. A release tag "vX.Y.Z" and a pre-release tag "vX.Y.Z-<suffix>"
// announce X.Y.Z. Everything else -- "dev", "undefined", a commit, a commit
// past a tag as git describe names it ("vX.Y.Z-N-gHEX"), a build of a dirty
// tree, a number above support.MaxReleaseNumber -- is not a release build and
// announces 0.0.0.
func announcedRelease(version string) support.Release {
	var notARelease support.Release // 0.0.0

	if strings.HasSuffix(version, "-dirty") || pastATag.MatchString(version) {
		return notARelease
	}

	tag, found := strings.CutPrefix(version, "v")
	if !found {
		return notARelease
	}

	core, _, _ := strings.Cut(tag, "-")

	release, err := support.ParseRelease(core)
	if err != nil {
		return notARelease
	}

	return release
}

// pastATag matches the suffix git describe appends to a tag for a commit
// after it: the number of commits since the tag and "g" with the abbreviated
// commit hash.
var pastATag = regexp.MustCompile(`-[0-9]+-g[0-9a-f]+$`)

// announcedCapabilities is the capabilities every build implements -- the
// four ceremonies and later vault versions -- and one family capability for
// each family of chains that actually serves something.
//
// Announcing later vault versions makes a hub send this node proposals of
// later versions, notices of where they stand, lineages and the node's own
// decisions, and include it in replacements; every one of those frames has a
// handler. Share backup and restore are not announced: until share backups
// are, the three backup round frames are dropped without a word and no
// recovery key is issued or announced (announcesShareBackups), and the backup
// inventory request and the restore frames are answered as unsupported.
//
// "Serves" is read from the family itself rather than from a second list of
// names: a family with no actions accepts no intent, so it can sign nothing
// and announces nothing. That is how the Solana stub in ProvideChainSet stays
// out of the list while still being in the set.
func announcedCapabilities(chains chain.Set) ([]support.Capability, error) {
	names := []string{
		string(support.VaultAcceptV1),
		string(support.AccountDKGV1),
		string(support.AccountActivateV1),
		string(support.TransactionSignV1),
		string(support.VaultReviseV1),
	}

	for id, family := range chains {
		if len(family.Actions()) > 0 {
			names = append(names, string(support.FamilyV1(id)))
		}
	}

	capabilities, err := support.NormalizeCapabilities(names)
	if err != nil {
		return nil, werr.Wrapf(err, "composing the announced capabilities")
	}

	return capabilities, nil
}

// announcesShareBackups reports whether the announcement names share
// backups: the backup plane takes part in backup rounds and issues and
// announces recovery keys only then.
func announcesShareBackups(announcement pairing.Announcement) bool {
	return slices.Contains(announcement.Capabilities, support.AccountBackupV1)
}
