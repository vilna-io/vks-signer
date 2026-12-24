package pairing

import (
	"slices"
	"time"

	"github.com/vilna-io/vks-core/support"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// Announcement is what a hello said about this build: its release (0.0.0 for
// a build that is not a release) and its capabilities, strictly ascending by
// byte order and unique. It is kept beside the Hub's answer so the operator
// sees which announcement that answer was about.
type Announcement struct {
	Release      support.Release
	Capabilities []support.Capability
}

// AnnouncesShareBackups reports whether the announcement names share
// backups. Until it does, the node takes no part in backup rounds and issues
// and announces no recovery key.
func (a Announcement) AnnouncesShareBackups() bool {
	return slices.Contains(a.Capabilities, support.AccountBackupV1)
}

// AnnouncesShareRestore reports whether the announcement names share
// restore. Until it does, the node takes no part in the transfer of an
// account to a later version of its vault.
func (a Announcement) AnnouncesShareRestore() bool {
	return slices.Contains(a.Capabilities, support.AccountRestoreV1)
}

// CapabilityNames renders capabilities as their names, in the order given:
// a hello's capabilities are signed in that order. The result is never nil,
// so no capabilities is an empty list rather than an absent one.
func CapabilityNames(capabilities []support.Capability) []string {
	names := make([]string, len(capabilities))
	for i, capability := range capabilities {
		names[i] = string(capability)
	}

	return names
}

// SupportAdmission is a Hub hello's answer about the announced release: the
// Hub's own release and the support status it gave. Both come from a hello
// whose signature verified under the pinned Hub key.
type SupportAdmission struct {
	HubRelease support.Release
	Status     support.Status
}

// SupportRefusal is what a verified refusal says: the oldest release the Hub
// accepts now, and why it refused this one. The nonce, signer, Hub and
// signature it was verified with are not kept: they answer one connection
// attempt and mean nothing to a later reader.
type SupportRefusal struct {
	MinimumRelease support.Release
	Reason         support.Reason
	Detail         string
}

// SupportAnswer is the Hub's last answer to this signer's announcement:
// exactly one of Admission and Refusal is set. ObservedAt is when this signer
// received it, by its own clock.
type SupportAnswer struct {
	Admission  *SupportAdmission
	Refusal    *SupportRefusal
	ObservedAt time.Time
}

// SupportPolicy is the latest verified support policy, kept as it arrived:
// the canonical bytes and the Hub's signature over them. The worker verifies
// it against the pinned Hub key before storing it; a reader decodes the bytes
// to render them and does not verify them again. IssuedAtUnixMs is the
// policy's own issue time, the value the "never older" rule compares.
type SupportPolicy struct {
	Signed         SignedArtifact
	IssuedAtUnixMs int64
}

// HubSupport is what the worker recorded about the paired Hub's support for
// this build: the last announcement and answer, and the latest verified
// policy, nil until one was recorded.
type HubSupport struct {
	HubID        ids.HubID
	Announcement Announcement
	Answer       SupportAnswer
	Policy       *SupportPolicy
}
