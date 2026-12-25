package transferservice_test

import (
	"crypto/rand"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/keyprofile"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/infrastructure/cbmpc"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/backuptest"
	"github.com/vilna-io/vks-signer/internal/testutil/transfertest"
)

// challengeNonceLen is the length of an activation challenge's nonce.
const challengeNonceLen = 32

// restoredWorld is a vault whose last holder L lost its share and whose current
// version gives L's seat to N, after N restored the seat's share at key
// epoch 1 from the kept holders' parts: the world, N, the try's manifest and
// N's restored share, opened from its sealed row and zeroed when the test
// ends.
type restoredWorld struct {
	world    *transfertest.World
	n        *transfertest.Party
	manifest artifacts.AccountManifest
	restored mpc.Material
}

// restoredSeat makes a vault of parties holders under the rule made by rule,
// in layout, and runs an honest restore of L's seat for N: N admits the try
// through the manifest door, every kept holder issues its part from its own
// store, and N restores the share from the copy the first kept holder holds.
func restoredSeat(
	t *testing.T, parties int, rule func([]backuptest.Party) accessrule.Rule, layout transfertest.Layout,
) restoredWorld {
	t.Helper()

	world := transfertest.NewWorldOf(t, parties, rule, layout)
	holders := slices.Clone(world.Parties)
	lost := holders[len(holders)-1]
	kept := holders[:len(holders)-1]
	seat := world.SeatOf(t, lost)
	newcomer := world.Replace(t, lost)
	keepHistory(t, world, newcomer)

	manifest := world.Manifest(1)
	admission := manifestDoor(manifest, world.Account.Certificate.KeyEpoch)
	requireAnswersNothing(t, admitManifest(t, world.Transfers(t, newcomer), admission), "")

	request := pairing.RestoreRequest{
		AccountID: world.Account.ID, AttemptID: admission.AttemptID, Manifest: manifest.Canonical(), Seat: seat,
		BackupHash: copyHash(t, world, kept[0], seat), DeadlineUnixMs: time.Now().Add(10 * time.Minute).UnixMilli(),
		IncludeBackup: false, Certificate: nil,
	}

	parts := make([]pairing.SignedArtifact, 0, len(kept))

	for _, issuer := range kept {
		outcome := issue(t, world.Transfers(t, issuer), request, world.Directory())
		require.NotNil(t, outcome.Part, "party %s answered no part", issuer.ID)
		parts = append(parts, pairing.SignedArtifact{
			Canonical: outcome.Part.Canonical, IdentitySignature: outcome.Part.IdentitySignature,
		})
	}

	keys := make([]pairing.SignedArtifact, 0, len(holders))

	for _, holder := range holders {
		key, found, err := postgres.NewRecoveryKeyRepo(holder.Owner).Newest(t.Context(), world.VaultID())
		require.NoError(t, err)
		require.True(t, found)

		keys = append(keys, pairing.SignedArtifact{
			Canonical: key.Announcement.Canonical, IdentitySignature: key.Announcement.IdentitySignature,
		})
	}

	copied := storedCopy(t, kept[0], request.BackupHash)
	outcome := restoreWith(t, world.Transfers(t, newcomer), pairing.RestoreBundle{
		AccountID: world.Account.ID, AttemptID: admission.AttemptID, Manifest: request.Manifest,
		Certificate: *transfertest.CertificateFrame(world.Account.Certificate),
		Backup:      pairing.SignedArtifact{Canonical: copied.Canonical, IdentitySignature: copied.IdentitySignature},
		Parts:       parts, RecoveryKeys: keys, DeadlineUnixMs: request.DeadlineUnixMs,
	})
	require.NotNil(t, outcome.Attestation, "N answered no restore attestation")

	attestation, err := artifacts.DecodeShareRestoreAttestation(outcome.Attestation.Canonical)
	require.NoError(t, err)
	require.Empty(t, attestation.Refusal, "N refused the restore")

	share, found := restoredShareOf(t, newcomer, world.Account.ID)
	require.True(t, found)

	material, err := newcomer.Custodian.Material().Open(t.Context(), domainsigner.MaterialBinding{
		AccountID: world.Account.ID, KeyEpoch: share.KeyEpoch, Suite: protocol.Suite(share.Suite),
		BackendVersion: share.BackendVersion,
	}, share.Sealed)
	require.NoError(t, err, "N's custodian does not open the share it sealed")
	t.Cleanup(material.Zero)

	return restoredWorld{world: world, n: newcomer, manifest: manifest, restored: material}
}

// quorumFailure is a minimal quorum whose signature did not come out right:
// its position in the rule's minimal quorums, the positions of its members
// in the version's participants and, by position, the class of each failing
// member's error. Nothing in it is a key, a share or an id.
type quorumFailure struct {
	Quorum  int
	Members []int
	Classes map[int]string
}

// errorClasses are the sentinels a failing member's error is classified by.
//
//nolint:gochecknoglobals // a fixed table of the test's classification.
var errorClasses = []struct {
	name string
	err  error
}{
	{"manifest_mismatch", mpc.ErrManifestMismatch},
	{"material_unusable", mpc.ErrMaterialUnusable},
	{"invalid_access", cbmpc.ErrInvalidAccess},
	{"invalid_blob", cbmpc.ErrInvalidBlob},
	{"invalid_roster", cbmpc.ErrInvalidRoster},
	{"transport", cbmpc.ErrTransport},
	{"signature_routing", cbmpc.ErrSignatureRouting},
}

func classOf(err error) string {
	for _, class := range errorClasses {
		if errors.Is(err, class.err) {
			return class.name
		}
	}

	return "unclassified"
}

// A share N restored from backup copies signs the try's challenge digest
// under the version that seats N, together with the kept holders' own
// shares, in every minimal quorum of that version's rule: a self-test of the
// try runs each of them. Every quorum runs before the test judges, so a
// failure lists every quorum that failed, by position, and why.
func TestARestoredShareSignsTheTrysChallengeWithEveryMinimalQuorum(t *testing.T) {
	t.Parallel()

	for name, shape := range map[string]struct {
		parties int
		rule    func([]backuptest.Party) accessrule.Rule
		layout  transfertest.Layout
	}{
		"two of three, layout two":  {parties: 3, rule: backuptest.AnyTwo, layout: transfertest.LayoutTwo},
		"three of five, layout two": {parties: 5, rule: backuptest.AnyThree, layout: transfertest.LayoutTwo},
		"two of three, layout one":  {parties: 3, rule: backuptest.AnyTwo, layout: transfertest.LayoutOne},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			restoration := restoredSeat(t, shape.parties, shape.rule, shape.layout)
			world := restoration.world
			base := world.Account.Certificate
			suite := world.Account.Manifest.Protocol.Suite

			profile, found := keyprofile.For(suite)
			require.True(t, found)

			quorums, err := world.Current.AccessRule.MinimalQuorums()
			require.NoError(t, err)

			var (
				failures     []quorumFailure
				quorumsWithN int
			)

			for position, quorum := range quorums {
				challenge := tryChallenge(t, restoration, profile)
				if slices.Contains(quorum, restoration.n.ID.UUID()) {
					quorumsWithN++
				}

				failure, failed := signQuorum(t, restoration, quorum, challenge, profile, base.PublicKey)
				if failed {
					failure.Quorum = position
					failures = append(failures, failure)
				}
			}

			require.Empty(t, failures, "quorums that did not sign the challenge")
			require.Positive(t, quorumsWithN, "no minimal quorum contains N")
		})
	}
}

// tryChallenge is a fresh challenge of the try, as a self-test attempt of
// it names the try: its account, manifest and key epoch, and the base
// certificate's key.
func tryChallenge(t *testing.T, restoration restoredWorld, profile keyprofile.Profile) *artifacts.ActivationChallenge {
	t.Helper()

	nonce := make([]byte, challengeNonceLen)
	_, err := rand.Read(nonce)
	require.NoError(t, err)

	challenge := &artifacts.ActivationChallenge{
		Version: artifacts.ActivationChallengeVersion, AccountID: restoration.world.Account.ID.UUID(),
		AccountManifestHash: restoration.manifest.Hash(), KeyEpoch: restoration.manifest.KeyEpoch,
		AttemptID: uuid.Must(uuid.NewV7()), PublicKey: restoration.world.Account.Certificate.PublicKey, Nonce: nonce,
	}
	require.NoError(t, challenge.Validate(profile))

	return challenge
}

// signQuorum has quorum sign the challenge's digest under the current
// version, N with its restored share and every kept member with its own,
// and reports whether the quorum failed and how: a member's error, or a
// signature that does not verify under publicKey.
func signQuorum(
	t *testing.T,
	restoration restoredWorld,
	quorum accessrule.Quorum,
	challenge *artifacts.ActivationChallenge,
	profile keyprofile.Profile,
	publicKey []byte,
) (quorumFailure, bool) {
	t.Helper()

	members := make([]backuptest.Party, 0, len(quorum))
	shares := make(map[ids.SignerID]mpc.Material, len(quorum))
	failure := quorumFailure{Quorum: 0, Members: make([]int, 0, len(quorum)), Classes: map[int]string{}}
	positions := make(map[ids.SignerID]int, len(quorum))

	for _, member := range quorum {
		id := ids.SignerID(member)
		party := partyOfWorld(t, restoration.world, id)
		members = append(members, party.Party)

		position := slices.IndexFunc(restoration.world.Current.Participants, func(p artifacts.Participant) bool {
			return p.SignerID == member
		})
		require.GreaterOrEqual(t, position, 0, "a quorum member holds no seat in the current version")

		positions[id] = position
		failure.Members = append(failure.Members, position)

		if id == restoration.n.ID {
			shares[id] = restoration.restored
		} else {
			shares[id] = restoration.world.Account.Shares[id]
		}
	}

	digest := challenge.Digest()
	version := restoration.world.Current
	signature, errs := backuptest.SignEach(t, members, version, restoration.world.Account.Manifest.Protocol.Suite,
		shares, digest)

	for id, err := range errs {
		failure.Classes[positions[id]] = classOf(err)
	}

	if len(errs) > 0 {
		return failure, true
	}

	if signature == nil || profile.Verify(publicKey, digest[:], signature) != nil {
		failure.Classes[failure.Members[0]] = "signature_invalid"

		return failure, true
	}

	return failure, false
}

// partyOfWorld is the world's party with id.
func partyOfWorld(t *testing.T, world *transfertest.World, id ids.SignerID) *transfertest.Party {
	t.Helper()

	index := slices.IndexFunc(world.Parties, func(p *transfertest.Party) bool { return p.ID == id })
	require.GreaterOrEqual(t, index, 0, "no party of the world is signer %s", id)

	return world.Parties[index]
}
