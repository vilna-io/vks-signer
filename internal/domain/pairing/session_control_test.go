package pairing_test

import (
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
)

// decision is one signed vault decision whose three fields are told apart by
// tag, so a case that changes one field changes nothing else.
func decision(tag string) pairing.SignedVaultDecision {
	return pairing.SignedVaultDecision{
		Acceptance: pairing.SignedArtifact{
			Canonical: []byte("acceptance-" + tag), IdentitySignature: []byte("signature-" + tag),
		},
		IdentityPublicKey: []byte("key-" + tag),
	}
}

func noticeControl() pairing.Control {
	return pairing.Control{
		Class: pairing.ControlVaultRevisionNotice,
		Notice: &pairing.VaultNotice{
			ManifestCanonical: []byte("manifest"),
			Outcome:           pairing.NoticeOutcomeAcceptedByAll,
			Decisions:         []pairing.SignedVaultDecision{decision("a"), decision("b")},
		},
	}
}

// changedNotice copies the base notice deeply, so a case that edits the copy
// cannot reach the base through a shared slice.
func changedNotice(change func(*pairing.VaultNotice)) pairing.Control {
	control := noticeControl()
	notice := *control.Notice
	notice.ManifestCanonical = append([]byte(nil), notice.ManifestCanonical...)
	notice.Decisions = append([]pairing.SignedVaultDecision(nil), notice.Decisions...)
	change(&notice)
	control.Notice = &notice

	return control
}

// A notice is recognised as a repeat by its identity digest, so everything a
// later reaction acts on must enter it: otherwise the Hub could replay a
// notice with altered decisions under the identity of one already handled.
func TestNoticeIdentityDigestCoversItsDecisions(t *testing.T) {
	t.Parallel()

	base := noticeControl()

	changes := map[string]pairing.Control{
		"a changed decision": changedNotice(func(n *pairing.VaultNotice) {
			n.Decisions[1] = decision("c")
		}),
		"a changed decision artifact": changedNotice(func(n *pairing.VaultNotice) {
			n.Decisions[1].Acceptance.Canonical = []byte("acceptance-c")
		}),
		"a changed decision signature": changedNotice(func(n *pairing.VaultNotice) {
			n.Decisions[1].Acceptance.IdentitySignature = []byte("signature-c")
		}),
		"a changed decision key": changedNotice(func(n *pairing.VaultNotice) {
			n.Decisions[1].IdentityPublicKey = []byte("key-c")
		}),
		"an added decision": changedNotice(func(n *pairing.VaultNotice) {
			n.Decisions = append(n.Decisions, decision("c"))
		}),
		"a removed decision": changedNotice(func(n *pairing.VaultNotice) {
			n.Decisions = n.Decisions[:1]
		}),
		"a reordered pair of decisions": changedNotice(func(n *pairing.VaultNotice) {
			n.Decisions[0], n.Decisions[1] = n.Decisions[1], n.Decisions[0]
		}),
		"a changed outcome": changedNotice(func(n *pairing.VaultNotice) {
			n.Outcome = pairing.NoticeOutcomeRejected
		}),
		"a changed manifest byte": changedNotice(func(n *pairing.VaultNotice) {
			n.ManifestCanonical[0] ^= 0x01
		}),
		"a boundary moved between a decision's acceptance and its signature": changedNotice(
			func(n *pairing.VaultNotice) {
				n.Decisions[0].Acceptance.Canonical = []byte("acceptance-as")
				n.Decisions[0].Acceptance.IdentitySignature = []byte("ignature-a")
			}),
		"a boundary moved between a decision's signature and its key": changedNotice(
			func(n *pairing.VaultNotice) {
				n.Decisions[0].Acceptance.IdentitySignature = []byte("signature-ak")
				n.Decisions[0].IdentityPublicKey = []byte("ey-a")
			}),
	}

	for name, changed := range changes {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			require.NotEqual(t, base.IdentityDigest(), changed.IdentityDigest(),
				"two notices differing in %s hash alike", name)
			require.NotEqual(t, base.Key(), changed.Key())
		})
	}

	require.Equal(t, base.IdentityDigest(), noticeControl().IdentityDigest(),
		"the same notice delivered twice must be recognised as one")
}

// A boundary between the manifest and the outcome must not shift unseen: a
// manifest ending in the outcome's first letters is another notice.
func TestNoticeIdentityDigestSeparatesTheManifestFromTheOutcome(t *testing.T) {
	t.Parallel()

	left := pairing.Control{
		Class:  pairing.ControlVaultRevisionNotice,
		Notice: &pairing.VaultNotice{ManifestCanonical: []byte("mr"), Outcome: "ejected", Decisions: nil},
	}
	right := pairing.Control{
		Class:  pairing.ControlVaultRevisionNotice,
		Notice: &pairing.VaultNotice{ManifestCanonical: []byte("m"), Outcome: "rejected", Decisions: nil},
	}

	require.NotEqual(t, left.IdentityDigest(), right.IdentityDigest())
}

func lineageControl(vaultID ids.VaultID) pairing.Control {
	return pairing.Control{
		Class: pairing.ControlVaultLineage,
		Lineage: &pairing.VaultLineageFrame{
			VaultID: vaultID,
			Versions: []pairing.VaultVersionFrame{
				{ManifestCanonical: []byte("root"), Acceptances: nil},
				{ManifestCanonical: []byte("next"), Acceptances: []pairing.SignedVaultDecision{decision("a")}},
			},
		},
	}
}

// Each version's decisions are counted, so a decision cannot slide across a
// version boundary: without the count, a version holding one decision before
// a version with none writes the same fields as a version with none before a
// version whose manifest is that decision's first field.
func TestLineageIdentityDigestCountsEachVersionsDecisions(t *testing.T) {
	t.Parallel()

	vaultID := ids.VaultID(uuid.New())
	lineage := func(versions ...pairing.VaultVersionFrame) pairing.Control {
		return pairing.Control{
			Class:   pairing.ControlVaultLineage,
			Lineage: &pairing.VaultLineageFrame{VaultID: vaultID, Versions: versions},
		}
	}

	left := lineage(
		pairing.VaultVersionFrame{ManifestCanonical: []byte("root"), Acceptances: []pairing.SignedVaultDecision{{
			Acceptance:        pairing.SignedArtifact{Canonical: []byte("x"), IdentitySignature: []byte("y")},
			IdentityPublicKey: []byte("z"),
		}}},
		pairing.VaultVersionFrame{ManifestCanonical: []byte("next"), Acceptances: nil},
	)
	right := lineage(
		pairing.VaultVersionFrame{ManifestCanonical: []byte("root"), Acceptances: nil},
		pairing.VaultVersionFrame{ManifestCanonical: []byte("x"), Acceptances: []pairing.SignedVaultDecision{{
			Acceptance:        pairing.SignedArtifact{Canonical: []byte("y"), IdentitySignature: []byte("z")},
			IdentityPublicKey: []byte("next"),
		}}},
	)

	require.NotEqual(t, left.IdentityDigest(), right.IdentityDigest())
}

// A lineage is recognised as a repeat the same way, so its vault, every
// version and every acceptance enter the digest, each list counted.
func TestLineageIdentityDigestCoversItsVersions(t *testing.T) {
	t.Parallel()

	vaultID := ids.VaultID(uuid.New())
	base := lineageControl(vaultID)

	edit := func(change func(*pairing.VaultLineageFrame)) pairing.Control {
		control := lineageControl(vaultID)
		change(control.Lineage)

		return control
	}

	changes := map[string]pairing.Control{
		"another vault": edit(func(l *pairing.VaultLineageFrame) { l.VaultID = ids.VaultID(uuid.New()) }),
		"a changed manifest byte": edit(func(l *pairing.VaultLineageFrame) {
			l.Versions[1].ManifestCanonical = []byte("nexu")
		}),
		"an added version": edit(func(l *pairing.VaultLineageFrame) {
			l.Versions = append(l.Versions, pairing.VaultVersionFrame{ManifestCanonical: []byte("third")})
		}),
		"a changed acceptance": edit(func(l *pairing.VaultLineageFrame) {
			l.Versions[1].Acceptances[0] = decision("b")
		}),
		"an acceptance moved to another version": edit(func(l *pairing.VaultLineageFrame) {
			l.Versions[0].Acceptances, l.Versions[1].Acceptances = l.Versions[1].Acceptances, nil
		}),
		"a boundary moved between two manifests": edit(func(l *pairing.VaultLineageFrame) {
			l.Versions[0].ManifestCanonical = []byte("rootn")
			l.Versions[1].ManifestCanonical = []byte("ext")
		}),
	}

	for name, changed := range changes {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			require.NotEqual(t, base.IdentityDigest(), changed.IdentityDigest(),
				"two lineages differing in %s hash alike", name)
		})
	}

	require.Equal(t, base.IdentityDigest(), lineageControl(vaultID).IdentityDigest())
}

func ownDecisionsControl(vaultID ids.VaultID) pairing.Control {
	return pairing.Control{
		Class: pairing.ControlOwnDecisions,
		OwnDecisions: &pairing.OwnDecisionsFrame{
			VaultID: vaultID,
			Decisions: []pairing.SignedArtifact{
				{Canonical: []byte("first"), IdentitySignature: []byte("one")},
				{Canonical: []byte("second"), IdentitySignature: []byte("two")},
			},
		},
	}
}

func TestOwnDecisionsIdentityDigestCoversItsDecisions(t *testing.T) {
	t.Parallel()

	vaultID := ids.VaultID(uuid.New())
	base := ownDecisionsControl(vaultID)

	edit := func(change func(*pairing.OwnDecisionsFrame)) pairing.Control {
		control := ownDecisionsControl(vaultID)
		change(control.OwnDecisions)

		return control
	}

	changes := map[string]pairing.Control{
		"another vault": edit(func(o *pairing.OwnDecisionsFrame) { o.VaultID = ids.VaultID(uuid.New()) }),
		"a changed decision": edit(func(o *pairing.OwnDecisionsFrame) {
			o.Decisions[0].Canonical = []byte("firsu")
		}),
		"a changed signature": edit(func(o *pairing.OwnDecisionsFrame) {
			o.Decisions[0].IdentitySignature = []byte("onf")
		}),
		"a removed decision": edit(func(o *pairing.OwnDecisionsFrame) { o.Decisions = o.Decisions[:1] }),
		"a reordered pair": edit(func(o *pairing.OwnDecisionsFrame) {
			o.Decisions[0], o.Decisions[1] = o.Decisions[1], o.Decisions[0]
		}),
		"a boundary moved between a decision and its signature": edit(func(o *pairing.OwnDecisionsFrame) {
			o.Decisions[0].Canonical = []byte("firsto")
			o.Decisions[0].IdentitySignature = []byte("ne")
		}),
	}

	for name, changed := range changes {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			require.NotEqual(t, base.IdentityDigest(), changed.IdentityDigest(),
				"two own-decision lists differing in %s hash alike", name)
		})
	}
}

// The three vault frames carry their content in arms of their own, so the
// digest must also say WHICH arm it read: a lineage and an own-decision list
// of one vault with nothing else in them are still two different frames, and
// so are a notice with no decisions and a control with no notice at all.
//
// Both controls of the first pair carry the same class on purpose: the class
// is the digest's first field, so with two classes the pair would differ there
// and the test could not see whether the arms themselves are told apart. The
// decoder never builds such a value; the digest must not depend on that.
func TestTheVaultFrameArmsCannotBeConfusedWithEachOther(t *testing.T) {
	t.Parallel()

	vaultID := ids.VaultID(uuid.New())

	lineage := pairing.Control{
		Class:   pairing.ControlVaultLineage,
		Lineage: &pairing.VaultLineageFrame{VaultID: vaultID, Versions: nil},
	}
	ownDecisions := pairing.Control{
		Class:        pairing.ControlVaultLineage,
		OwnDecisions: &pairing.OwnDecisionsFrame{VaultID: vaultID, Decisions: nil},
	}
	require.NotEqual(t, lineage.IdentityDigest(), ownDecisions.IdentityDigest())

	emptyNotice := pairing.Control{
		Class:  pairing.ControlVaultRevisionNotice,
		Notice: &pairing.VaultNotice{ManifestCanonical: nil, Outcome: "", Decisions: nil},
	}
	noNotice := pairing.Control{Class: pairing.ControlVaultRevisionNotice}
	require.NotEqual(t, emptyNotice.IdentityDigest(), noNotice.IdentityDigest())
}

// The outcome names are what a later reaction and a log line read, and the
// unknown one is what an empty or unrecognised outcome becomes.
func TestNoticeOutcomeNamesAreTheirPublishedText(t *testing.T) {
	t.Parallel()

	names := make([]string, 0, len(pairing.NoticeOutcomeValues()))
	for _, outcome := range pairing.NoticeOutcomeValues() {
		names = append(names, outcome.String())
	}

	require.Equal(t, []string{
		"accepted_by_all", "rejected", "expired_incomplete", "client_stopped", "proposed", "unknown",
	}, names)
}

// Two account manifests that differ only in the base key epoch they name are
// two controls: the signer refuses a manifest whose base it does not hold,
// so one with another base must never pass for a repeat of it.
func TestTheBaseKeyEpochIsPartOfTheIdentityDigest(t *testing.T) {
	t.Parallel()

	manifest := pairing.Control{
		Class:     pairing.ControlAccountManifest,
		Canonical: []byte("account manifest"),
		AccountID: ids.AccountID(uuid.Must(uuid.NewV7())),
		AttemptID: ids.AttemptID(uuid.Must(uuid.NewV7())),
		KeyEpoch:  2,
	}
	other := manifest
	other.BaseKeyEpoch = 1

	require.NotEqual(t, manifest.IdentityDigest(), other.IdentityDigest())
}

// The proofs of a spent key epoch are a fact of the try a manifest
// announces: a hub that changes them under a queued attempt meets the lane's
// conflict instead of coalescing into it, while the timing fields stay out of
// the identity and an absent list is the empty one.
func TestTheIdentityDigestCoversTheProofs(t *testing.T) {
	t.Parallel()

	proof := func(tag string) pairing.SignedArtifact {
		return pairing.SignedArtifact{
			Canonical: []byte("acceptance-" + tag), IdentitySignature: []byte("signature-" + tag),
		}
	}
	manifest := pairing.Control{
		Class:            pairing.ControlAccountManifest,
		Canonical:        []byte("account manifest"),
		AccountID:        ids.AccountID(uuid.Must(uuid.NewV7())),
		AttemptID:        ids.AttemptID(uuid.Must(uuid.NewV7())),
		KeyEpoch:         3,
		BaseKeyEpoch:     1,
		DeadlineUnixMs:   900,
		SpentEpochProofs: []pairing.SignedArtifact{proof("a"), proof("b")},
	}

	resigned := manifest
	resigned.SpentEpochProofs = []pairing.SignedArtifact{proof("a"), proof("b")}
	resigned.SpentEpochProofs[1].IdentitySignature = []byte("signature-c")
	require.NotEqual(t, manifest.IdentityDigest(), resigned.IdentityDigest(),
		"a changed proof signature passed for the same control")

	extended := manifest
	extended.DeadlineUnixMs = 1900
	require.Equal(t, manifest.IdentityDigest(), extended.IdentityDigest(),
		"an extended deadline made another control")

	absent, empty := manifest, manifest
	absent.SpentEpochProofs, empty.SpentEpochProofs = nil, []pairing.SignedArtifact{}
	require.Equal(t, absent.IdentityDigest(), empty.IdentityDigest(),
		"an absent list of proofs and an empty one made two controls")

	// The count is a boundary of its own: a proof moved into the
	// certificate acceptances writes the same fields in the same order.
	moved := absent
	moved.Acceptances = []pairing.SignedArtifact{proof("a")}
	alone := absent
	alone.SpentEpochProofs = []pairing.SignedArtifact{proof("a")}
	require.NotEqual(t, moved.IdentityDigest(), alone.IdentityDigest(),
		"a proof and a certificate acceptance hashed alike")
}
