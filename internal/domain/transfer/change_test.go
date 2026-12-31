package transfer_test

import (
	"bytes"
	"math"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
)

// changeCast is the vault of the cases: the account's base stands on v0, held
// by a, b and c under two of three; v1, the node's current final version,
// gives c's seat to n; v2 gives that seat to m. The node is a, a holder that
// stays.
type changeCast struct {
	a, b, c, n, m ids.SignerID
	seats         map[ids.SignerID]string
	vaultID       ids.VaultID
	accountID     ids.AccountID
	v0, v1, v2    vault.Version
	now           time.Time
}

func newChangeCast() changeCast {
	cast := changeCast{
		a: ids.NewSignerID(), b: ids.NewSignerID(), c: ids.NewSignerID(),
		n: ids.NewSignerID(), m: ids.NewSignerID(),
		seats:     map[ids.SignerID]string{},
		vaultID:   ids.VaultID(uuid.New()),
		accountID: ids.AccountID(uuid.New()),
		now:       time.UnixMilli(1_800_000_000_000).UTC(),
	}

	seatA, seatB, seatC := artifacts.NewSeat(uuid.New()), artifacts.NewSeat(uuid.New()), artifacts.NewSeat(uuid.New())
	cast.v0 = cast.version(0, map[ids.SignerID]string{cast.a: seatA, cast.b: seatB, cast.c: seatC})
	cast.v1 = cast.version(1, map[ids.SignerID]string{cast.a: seatA, cast.b: seatB, cast.n: seatC})
	cast.v2 = cast.version(2, map[ids.SignerID]string{cast.a: seatA, cast.b: seatB, cast.m: seatC})

	return cast
}

// version is the vault's version at sequence, its participants on their
// seats under two of them all.
func (c changeCast) version(sequence uint64, seats map[ids.SignerID]string) vault.Version {
	participants := make([]artifacts.Participant, 0, len(seats))
	optional := make([]accessrule.SignerID, 0, len(seats))

	for signer, seat := range seats {
		participants = append(participants, artifacts.Participant{SignerID: signer.UUID(), Seat: seat})
		optional = append(optional, signer.UUID())
	}

	manifest := artifacts.VaultManifest{
		Version:      artifacts.VaultManifestVersion,
		VaultID:      c.vaultID.UUID(),
		Sequence:     sequence,
		Participants: participants,
		AccessRule:   accessrule.Rule{Required: nil, Optional: optional, Threshold: 2},
	}

	return vault.Version{
		VaultID:   c.vaultID,
		VaultHash: manifest.Hash(),
		Sequence:  sequence,
		Manifest:  manifest,
		Status:    vault.VersionStatusFinal,
	}
}

// ascending is the signers in strictly ascending order of their id bytes.
func ascending(signers ...ids.SignerID) []ids.SignerID {
	sorted := slices.Clone(signers)
	slices.SortFunc(sorted, func(x, y ids.SignerID) int { return x.Compare(y) })

	return sorted
}

// validChange is a change the node admits as a holder that stays: key epoch
// 1 from the base at 0, run by a and b, on the node's current final version
// v1, with every count and limit to spare.
func (c changeCast) validChange() transfer.ChangeInput {
	manifest := artifacts.AccountManifest{
		Version:         artifacts.AccountManifestVersion,
		AccountID:       c.accountID.UUID(),
		VaultHash:       c.v1.VaultHash,
		AddressFormat:   protocol.AddressFormatEVM,
		Suite:           protocol.SuiteCBMPCEcdsaMPACv1,
		KeyEpoch:        1,
		CreatedAtUnixMs: c.now.Add(-time.Minute).UnixMilli(),
		ExpiresAtUnixMs: c.now.Add(time.Hour).UnixMilli(),
	}

	baseManifest := manifest
	baseManifest.VaultHash, baseManifest.KeyEpoch = c.v0.VaultHash, 0

	base := &artifacts.AccountCertificate{
		AccountID:       c.accountID.UUID(),
		VaultManifest:   c.v0.Manifest,
		VaultHash:       c.v0.VaultHash,
		AccountManifest: baseManifest,
		KeyEpoch:        0,
	}

	current, baseVersion := c.v1, c.v0

	return transfer.ChangeInput{
		Frame: transfer.ChangeFrame{
			AccountID:      c.accountID,
			AttemptID:      ids.AttemptID(uuid.New()),
			Manifest:       manifest.Canonical(),
			Decoded:        &manifest,
			KeyEpoch:       1,
			BaseKeyEpoch:   0,
			Quorum:         ascending(c.a, c.b),
			Proofs:         nil,
			StartsAtUnixMs: c.now.UnixMilli(),
			DeadlineUnixMs: c.now.Add(30 * time.Minute).UnixMilli(),
		},
		RequestHash:      "sha256:request",
		Now:              c.now,
		Self:             c.a,
		Suites:           []protocol.Suite{protocol.SuiteCBMPCEcdsaMPACv1},
		RunOfAttempt:     nil,
		Current:          &current,
		Target:           transfer.VersionStandingCurrent,
		Base:             base,
		BaseIsLatest:     true,
		BaseVersion:      &baseVersion,
		ActiveShare:      true,
		Held:             nil,
		GreatestAccepted: nil,
		ProofSigners:     nil,
		Counts:           account.Counts{Runs: 0, SelfTests: 0, Acceptances: 0},
		Counted:          3,
		MaxAccounts:      10,
	}
}

// atKeyEpoch names keyEpoch in the frame and in its manifest alike.
func atKeyEpoch(input *transfer.ChangeInput, keyEpoch uint64) {
	input.Frame.KeyEpoch, input.Frame.Decoded.KeyEpoch = keyEpoch, keyEpoch
	input.Frame.Manifest = input.Frame.Decoded.Canonical()
}

// asNewHolder makes the node n, which holds c's seat in v1 and no seat in the
// base's version, and so no share of the base.
func (c changeCast) asNewHolder(input *transfer.ChangeInput) {
	input.Self, input.ActiveShare = c.n, false
}

// sameRun is the node's run of the frame's own request.
func sameRun(input *transfer.ChangeInput) *transfer.RunRef {
	return &transfer.RunRef{
		AccountID:   input.Frame.AccountID,
		RequestHash: input.RequestHash,
		Kind:        account.AttemptKindChange,
	}
}

func proof() pairing.SignedArtifact {
	return pairing.SignedArtifact{Canonical: []byte("acceptance"), IdentitySignature: []byte("signature")}
}

// Every rule of a change admission, from the valid change with one field
// changed: the first rule the change fails is its reason, and a change that
// fails none is admitted in the node's role.
func TestJudgeChange(t *testing.T) {
	t.Parallel()

	cast := newChangeCast()
	refused := func(reason transfer.Reason) transfer.ChangeDecision {
		return transfer.ChangeDecision{Role: "", Reason: reason, Repeat: false}
	}
	admitted := func(role transfer.Role) transfer.ChangeDecision {
		return transfer.ChangeDecision{Role: role, Reason: "", Repeat: false}
	}

	cases := []struct {
		name   string
		change func(input *transfer.ChangeInput)
		want   transfer.ChangeDecision
	}{
		{"the valid change", func(*transfer.ChangeInput) {}, admitted(transfer.RoleStays)},
		{
			"a change with frame key epoch other than the manifest's is refused on the frame's account",
			func(input *transfer.ChangeInput) { input.Frame.KeyEpoch = 2 },
			refused(transfer.ReasonFrameMismatch),
		},
		{
			"a change whose frame names another account than the manifest",
			func(input *transfer.ChangeInput) { input.Frame.AccountID = ids.AccountID(uuid.New()) },
			refused(transfer.ReasonFrameMismatch),
		},
		{
			"a change with T not ascending",
			func(input *transfer.ChangeInput) { slices.Reverse(input.Frame.Quorum) },
			refused(transfer.ReasonQuorumNotAscending),
		},
		{
			"a change with an empty T",
			func(input *transfer.ChangeInput) { input.Frame.Quorum = nil },
			refused(transfer.ReasonQuorumNotAscending),
		},
		{
			"a change with a T of six",
			func(input *transfer.ChangeInput) {
				input.Frame.Quorum = ascending(cast.a, cast.b, cast.c, cast.n, cast.m, ids.NewSignerID())
			},
			refused(transfer.ReasonQuorumNotAscending),
		},
		{
			"a change with the manifest over the size bound",
			func(input *transfer.ChangeInput) {
				input.Frame.Manifest = bytes.Repeat([]byte{0x5a}, transfer.MaxManifestCanonicalBytes+1)
			},
			refused(transfer.ReasonManifestInvalid),
		},
		{
			"a change whose manifest did not decode",
			func(input *transfer.ChangeInput) { input.Frame.Decoded = nil },
			refused(transfer.ReasonManifestInvalid),
		},
		{
			"a change whose manifest does not validate",
			func(input *transfer.ChangeInput) { input.Frame.Decoded.Suite = protocol.SuiteCBMPCEddsaMPACv1 },
			refused(transfer.ReasonManifestInvalid),
		},
		{
			"a change with a key epoch not storable",
			func(input *transfer.ChangeInput) { atKeyEpoch(input, math.MaxInt64+1) },
			refused(transfer.ReasonManifestInvalid),
		},
		{
			"a change whose manifest's window is longer than 30 days",
			func(input *transfer.ChangeInput) {
				input.Frame.Decoded.ExpiresAtUnixMs = input.Frame.Decoded.CreatedAtUnixMs + 30*24*60*60*1000 + 1
			},
			refused(transfer.ReasonManifestInvalid),
		},
		{
			"a change whose manifest was created more than 5 minutes ahead",
			func(input *transfer.ChangeInput) {
				input.Frame.Decoded.CreatedAtUnixMs = cast.now.Add(5*time.Minute + time.Millisecond).UnixMilli()
			},
			refused(transfer.ReasonManifestInvalid),
		},
		{
			"a change whose attempt deadline passes the manifest's expiry",
			func(input *transfer.ChangeInput) {
				input.Frame.DeadlineUnixMs = input.Frame.Decoded.ExpiresAtUnixMs + 1
			},
			refused(transfer.ReasonManifestInvalid),
		},
		{
			"a change of a suite the node does not run",
			func(input *transfer.ChangeInput) { input.Suites = []protocol.Suite{protocol.SuiteCBMPCEddsaMPACv1} },
			refused(transfer.ReasonSuiteUnsupported),
		},
		{
			"a change with a replayed attempt id of another account",
			func(input *transfer.ChangeInput) {
				input.RunOfAttempt = sameRun(input)
				input.RunOfAttempt.AccountID = ids.AccountID(uuid.New())
			},
			refused(transfer.ReasonAttemptReused),
		},
		{
			"a change with a replayed attempt id of another request",
			func(input *transfer.ChangeInput) {
				input.RunOfAttempt = sameRun(input)
				input.RunOfAttempt.RequestHash = "sha256:another-request"
			},
			refused(transfer.ReasonAttemptReused),
		},
		{
			"a change with a replayed attempt id of another kind of run",
			func(input *transfer.ChangeInput) {
				input.RunOfAttempt = sameRun(input)
				input.RunOfAttempt.Kind = account.AttemptKindActivation
			},
			refused(transfer.ReasonAttemptReused),
		},
		{
			"a repeat of the node's run",
			func(input *transfer.ChangeInput) { input.RunOfAttempt = sameRun(input) },
			transfer.ChangeDecision{Role: "", Reason: "", Repeat: true},
		},
		{
			"a repeat with T not ascending is refused",
			func(input *transfer.ChangeInput) {
				input.RunOfAttempt = sameRun(input)
				slices.Reverse(input.Frame.Quorum)
			},
			refused(transfer.ReasonQuorumNotAscending),
		},
		{
			"a change in an expired window",
			func(input *transfer.ChangeInput) { input.Now = time.UnixMilli(input.Frame.DeadlineUnixMs) },
			refused(transfer.ReasonExpired),
		},
		{
			"a change past the manifest's expiry",
			func(input *transfer.ChangeInput) { input.Now = time.UnixMilli(input.Frame.Decoded.ExpiresAtUnixMs) },
			refused(transfer.ReasonExpired),
		},
		{
			"a change whose version is not yet final for the node",
			func(input *transfer.ChangeInput) { input.Target = transfer.VersionStandingNotYet },
			refused(transfer.ReasonVersionNotYet),
		},
		{
			"a change said to be current while the node holds no current version",
			func(input *transfer.ChangeInput) { input.Current = nil },
			refused(transfer.ReasonVersionNotYet),
		},
		{
			"a change whose version the node left",
			func(input *transfer.ChangeInput) { input.Target = transfer.VersionStandingLeft },
			refused(transfer.ReasonVersionLeft),
		},
		{
			"a change whose version is off the node's chain",
			func(input *transfer.ChangeInput) { input.Target = transfer.VersionStandingOffChain },
			refused(transfer.ReasonVersionOffChain),
		},
		{
			"a change to a version that gives the node no seat",
			func(input *transfer.ChangeInput) { input.Self = cast.c },
			refused(transfer.ReasonNoSeat),
		},
		{
			"a change whose base the node does not hold",
			func(input *transfer.ChangeInput) { input.Base = nil },
			refused(transfer.ReasonBaseNotYet),
		},
		{
			"a change whose base the node holds at another key epoch",
			func(input *transfer.ChangeInput) { input.Frame.BaseKeyEpoch = 1; atKeyEpoch(input, 2) },
			refused(transfer.ReasonBaseNotYet),
		},
		{
			"a change whose base is not the latest",
			func(input *transfer.ChangeInput) { input.BaseIsLatest = false },
			refused(transfer.ReasonBaseMoved),
		},
		{
			"a change of the base's account id",
			func(input *transfer.ChangeInput) { input.Base.AccountID = uuid.New() },
			refused(transfer.ReasonAccountChanged),
		},
		{
			"a change of the base's address format",
			func(input *transfer.ChangeInput) {
				input.Base.AccountManifest.AddressFormat = protocol.AddressFormatTron
			},
			refused(transfer.ReasonAccountChanged),
		},
		{
			"a change of the base's suite",
			func(input *transfer.ChangeInput) {
				input.Base.AccountManifest.AddressFormat = protocol.AddressFormatSolana
				input.Base.AccountManifest.Suite = protocol.SuiteCBMPCEddsaMPACv1
			},
			refused(transfer.ReasonAccountChanged),
		},
		{
			"a change to a version not later than the base's",
			func(input *transfer.ChangeInput) {
				input.Base.VaultHash, input.Base.VaultManifest = cast.v1.VaultHash, cast.v1.Manifest
				input.BaseVersion = new(cast.v1)
			},
			refused(transfer.ReasonVersionNotLater),
		},
		{
			"a change whose base's version the node holds no record of",
			func(input *transfer.ChangeInput) { input.BaseVersion = nil },
			refused(transfer.ReasonVersionNotLater),
		},
		{
			"a change whose base's version is of another vault",
			func(input *transfer.ChangeInput) { input.BaseVersion.VaultID = ids.VaultID(uuid.New()) },
			refused(transfer.ReasonVersionNotLater),
		},
		{
			"a change with T with a non-holder of the base",
			func(input *transfer.ChangeInput) { input.Frame.Quorum = ascending(cast.a, cast.b, cast.n) },
			refused(transfer.ReasonQuorumInvalid),
		},
		{
			"a change with T not a quorum of the base rule",
			func(input *transfer.ChangeInput) { input.Frame.Quorum = ascending(cast.a) },
			refused(transfer.ReasonQuorumInvalid),
		},
		{
			"a change with T with a member leaving the version",
			func(input *transfer.ChangeInput) { input.Frame.Quorum = ascending(cast.a, cast.c) },
			refused(transfer.ReasonQuorumInvalid),
		},
		{
			// A new holder is seated nowhere in the base's version, so a T
			// that names it is no set of the base's holders.
			"a change with a new holder in T",
			func(input *transfer.ChangeInput) {
				cast.asNewHolder(input)
				input.Frame.Quorum = ascending(cast.a, cast.n)
			},
			refused(transfer.ReasonQuorumInvalid),
		},
		{
			"a change to a stayer without its share",
			func(input *transfer.ChangeInput) { input.ActiveShare = false },
			refused(transfer.ReasonNoShare),
		},
		{
			"a change to a new holder",
			cast.asNewHolder,
			admitted(transfer.RoleNew),
		},
		{
			"a change with a proof that did not verify",
			func(input *transfer.ChangeInput) { input.Frame.Proofs = []pairing.SignedArtifact{proof()} },
			refused(transfer.ReasonProofInvalid),
		},
		{
			"a change with two proofs of one signer",
			func(input *transfer.ChangeInput) {
				input.Frame.Proofs = []pairing.SignedArtifact{proof(), proof()}
				input.ProofSigners = map[ids.SignerID]uint64{cast.b: 0}
			},
			refused(transfer.ReasonProofInvalid),
		},
		{
			"a change with valid proofs",
			func(input *transfer.ChangeInput) {
				input.Frame.Proofs = []pairing.SignedArtifact{proof()}
				input.ProofSigners = map[ids.SignerID]uint64{cast.b: 0}
			},
			admitted(transfer.RoleStays),
		},
		{
			"a change with the key epoch at the floor",
			func(input *transfer.ChangeInput) { input.GreatestAccepted = new(uint64(1)) },
			refused(transfer.ReasonEpochRefused),
		},
		{
			"a change with the key epoch sixteen above the floor",
			func(input *transfer.ChangeInput) { atKeyEpoch(input, 16) },
			admitted(transfer.RoleStays),
		},
		{
			"a change with the key epoch seventeen above the floor",
			func(input *transfer.ChangeInput) { atKeyEpoch(input, 17) },
			refused(transfer.ReasonEpochRefused),
		},
		{
			"a change with the run limit spent",
			func(input *transfer.ChangeInput) { input.Counts.Runs = transfer.MaxRunsPerCount },
			refused(transfer.ReasonRunLimit),
		},
		{
			"a change with one run left",
			func(input *transfer.ChangeInput) { input.Counts.Runs = transfer.MaxRunsPerCount - 1 },
			admitted(transfer.RoleStays),
		},
		{
			"a change to a new holder at the limit",
			func(input *transfer.ChangeInput) { cast.asNewHolder(input); input.Counted = input.MaxAccounts },
			refused(transfer.ReasonOverLimit),
		},
		{
			"a change to a new holder at the limit that holds the account provisioning",
			func(input *transfer.ChangeInput) {
				cast.asNewHolder(input)
				input.Counted = input.MaxAccounts
				input.Held = &account.Account{State: account.StateProvisioning}
			},
			admitted(transfer.RoleNew),
		},
		{
			"a change to a new holder at the limit whose row of the account failed",
			func(input *transfer.ChangeInput) {
				cast.asNewHolder(input)
				input.Counted = input.MaxAccounts
				input.Held = &account.Account{State: account.StateFailed}
			},
			refused(transfer.ReasonOverLimit),
		},
		{
			"a change to a stayer at the limit",
			func(input *transfer.ChangeInput) { input.Counted = input.MaxAccounts },
			admitted(transfer.RoleStays),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			input := cast.validChange()
			tc.change(&input)

			got := transfer.JudgeChange(input)
			require.Equal(t, tc.want, got)
			require.Equal(t, tc.want.Reason == "" && !tc.want.Repeat, got.Admitted())
		})
	}
}

// A base two versions behind the node's current one is a base like any
// other: the change is later by any number of versions.
func TestABaseTwoVersionsBehindIsAdmitted(t *testing.T) {
	t.Parallel()

	cast := newChangeCast()
	input := cast.validChange()
	input.Current = new(cast.v2)
	input.Frame.Decoded.VaultHash = cast.v2.VaultHash
	input.Frame.Manifest = input.Frame.Decoded.Canonical()
	input.Frame.Quorum = ascending(cast.a, cast.b)

	require.Equal(t, transfer.ChangeDecision{Role: transfer.RoleStays, Reason: "", Repeat: false},
		transfer.JudgeChange(input))
}

// The rules run in their order and the first that fails decides: each rule
// broken, from the last to the first, on top of every later one already
// broken, is the reason. The expiry rule comes after the attempt id's, so a
// repeat is recognised before it.
func TestTheFirstFailingRuleDecides(t *testing.T) {
	t.Parallel()

	cast := newChangeCast()
	input := cast.validChange()

	breaks := []struct {
		reason transfer.Reason
		change func(input *transfer.ChangeInput)
	}{
		{
			transfer.ReasonOverLimit,
			func(input *transfer.ChangeInput) { cast.asNewHolder(input); input.Counted = input.MaxAccounts },
		},
		{transfer.ReasonRunLimit, func(input *transfer.ChangeInput) { input.Counts.Runs = transfer.MaxRunsPerCount }},
		{transfer.ReasonEpochRefused, func(input *transfer.ChangeInput) { input.GreatestAccepted = new(uint64(1)) }},
		{transfer.ReasonProofInvalid, func(input *transfer.ChangeInput) {
			input.Frame.Proofs = []pairing.SignedArtifact{proof()}
		}},
		{transfer.ReasonNoShare, func(input *transfer.ChangeInput) { input.Self, input.ActiveShare = cast.a, false }},
		{transfer.ReasonQuorumInvalid, func(input *transfer.ChangeInput) { input.Frame.Quorum = ascending(cast.a) }},
		{transfer.ReasonVersionNotLater, func(input *transfer.ChangeInput) { input.BaseVersion.Sequence = 1 }},
		{transfer.ReasonAccountChanged, func(input *transfer.ChangeInput) {
			input.Base.AccountManifest.AddressFormat = protocol.AddressFormatTron
		}},
		{transfer.ReasonBaseMoved, func(input *transfer.ChangeInput) { input.BaseIsLatest = false }},
		{transfer.ReasonBaseNotYet, func(input *transfer.ChangeInput) { input.Base = nil }},
		{transfer.ReasonNoSeat, func(input *transfer.ChangeInput) { input.Self = cast.c }},
		{
			transfer.ReasonVersionOffChain,
			func(input *transfer.ChangeInput) { input.Target = transfer.VersionStandingOffChain },
		},
		{transfer.ReasonVersionLeft, func(input *transfer.ChangeInput) { input.Target = transfer.VersionStandingLeft }},
		{
			transfer.ReasonVersionNotYet,
			func(input *transfer.ChangeInput) { input.Target = transfer.VersionStandingNotYet },
		},
		{
			transfer.ReasonExpired,
			func(input *transfer.ChangeInput) { input.Now = time.UnixMilli(input.Frame.DeadlineUnixMs) },
		},
		{transfer.ReasonAttemptReused, func(input *transfer.ChangeInput) {
			input.RunOfAttempt = &transfer.RunRef{
				AccountID: ids.AccountID(uuid.New()), RequestHash: input.RequestHash, Kind: account.AttemptKindChange,
			}
		}},
		{transfer.ReasonSuiteUnsupported, func(input *transfer.ChangeInput) { input.Suites = nil }},
		{transfer.ReasonManifestInvalid, func(input *transfer.ChangeInput) {
			input.Frame.Manifest = bytes.Repeat([]byte{0x5a}, transfer.MaxManifestCanonicalBytes+1)
		}},
		{transfer.ReasonQuorumNotAscending, func(input *transfer.ChangeInput) { input.Frame.Quorum = nil }},
		{transfer.ReasonFrameMismatch, func(input *transfer.ChangeInput) { input.Frame.KeyEpoch = 9 }},
	}

	order := transfer.ReasonValues()
	require.Len(t, breaks, len(order), "every reason is broken once")

	for i, broken := range breaks {
		require.Equal(t, order[len(order)-1-i], broken.reason, "the breaks run from the last rule to the first")

		broken.change(&input)
		require.Equal(t, broken.reason, transfer.JudgeChange(input).Reason)
	}
}

// A repeat of the node's run is answered from that run whatever the node's
// state is: the run count it spent does not refuse it.
func TestARepeatAtTheRunLimitIsARepeat(t *testing.T) {
	t.Parallel()

	input := newChangeCast().validChange()
	input.RunOfAttempt = sameRun(&input)
	input.Counts.Runs = transfer.MaxRunsPerCount

	require.True(t, transfer.JudgeChange(input).Repeat)
}

// A repeat of the node's run is answered from that run after its window
// closed: the expiry rule comes after the attempt id's.
func TestARepeatAfterItsWindowIsARepeat(t *testing.T) {
	t.Parallel()

	input := newChangeCast().validChange()
	input.RunOfAttempt = sameRun(&input)
	input.Now = time.UnixMilli(input.Frame.Decoded.ExpiresAtUnixMs + 1)

	decision := transfer.JudgeChange(input)
	require.True(t, decision.Repeat)
	require.False(t, decision.Admitted())
}
