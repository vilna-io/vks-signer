package artifact_test

import (
	"bytes"
	"encoding/hex"
	"maps"
	"slices"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/backuptest"
	"github.com/vilna-io/vks-signer/internal/testutil/transfertest"
)

// A successor's draft as an honest hub assembles it, on real nodes: the
// world's account at key epoch 0 is moved to the version that gives its
// last holder's seat to a newcomer, the newcomer restored the seat, every
// holder attested its key and every minimal quorum self-tested the try at
// key epoch 1. The draft is judged from a kept holder, against the try it
// stores and the copies it keeps. The world is made once for the test
// binary; every test judges copies of what it made, and nothing reads a
// database after it is made.

// successorWorld is what the tests judge: the base the try continues and
// the honest draft; the draft completed with every holder's acceptance, a
// final certificate at the draft's own key epoch, and a draft that
// continues that one at the same key epoch; the kept holder's local view;
// its own key attestation signed again at another instant; another seat
// and the own public share of a third, which is not that seat's.
type successorWorld struct {
	base      *artifacts.AccountCertificate
	draft     *artifacts.AccountCertificate
	final     *artifacts.AccountCertificate
	sameEpoch *artifacts.AccountCertificate
	local     artifact.SuccessorLocal
	firstHash string
	resigned  artifact.Signed
	otherSeat string
	foreign   []byte
}

//nolint:gochecknoglobals // the one world every successor test judges, made once per test binary.
var successors struct {
	once  sync.Once
	world *successorWorld
}

// judged is a copy of the successor world, made by the first test that asks
// for it.
func judged(t *testing.T) successorWorld {
	t.Helper()

	successors.once.Do(func() { successors.world = makeSuccessorWorld(t) })
	require.NotNil(t, successors.world, "the successor world was not made: see the test that made it")

	made := *successors.world
	made.base = clone(t, made.base)
	made.draft = clone(t, made.draft)
	made.final = clone(t, made.final)
	made.sameEpoch = clone(t, made.sameEpoch)
	made.local.Chain = slices.Clone(made.local.Chain)
	made.local.Shares = maps.Clone(made.local.Shares)

	return made
}

func makeSuccessorWorld(t *testing.T) *successorWorld {
	t.Helper()

	world := transfertest.NewWorld(t, backuptest.AnyTwo, transfertest.LayoutTwo)
	tested := world.Test(t, world.RestoreSeat(t, world.Parties[len(world.Parties)-1]))
	draft := world.Draft(t, tested)
	kept := tested.Kept[0]

	made := &successorWorld{
		base: world.Account.Certificate, draft: draft, final: nil, sameEpoch: nil, local: localOf(t, world, kept),
		firstHash: world.First.Hash(), resigned: artifact.Signed{}, otherSeat: "", foreign: nil,
	}

	made.resigned = signedAgain(t, kept, made.local.KeyAttestation, func(attestation *artifacts.KeyAttestation) {
		attestation.CreatedAtUnixMs++
	})

	for _, holder := range world.Holders() {
		if seat := world.SeatOf(t, holder); seat != made.local.Seat && made.otherSeat == "" {
			made.otherSeat = seat
		}
	}

	require.NotEmpty(t, made.local.Shares[made.otherSeat], "the kept holder stores no share of another seat")

	for seat, shares := range made.local.Shares {
		if seat != made.otherSeat {
			made.foreign = shares[0]
		}
	}

	require.NotNil(t, made.foreign)
	require.NotEqual(t, made.local.Shares[made.otherSeat][0], made.foreign)

	made.final = completed(t, world, draft)
	made.sameEpoch = continuing(t, world, tested, draft, made.final)

	return made
}

// localOf is party's view of the try: the try it stores, its chain of the
// vault, and the own public share of every copy and pin of another seat it
// stores.
func localOf(t *testing.T, world *transfertest.World, party *transfertest.Party) artifact.SuccessorLocal {
	t.Helper()

	try, found, err := postgres.NewTransferRepo(party.Owner).AccountTry(t.Context(), world.Account.ID)
	require.NoError(t, err)
	require.True(t, found, "party %s stores no try of the account", party.ID)
	require.NotNil(t, try.KeyAttestation, "party %s stores no key attestation of the try", party.ID)

	versions, err := postgres.NewVaultVersionRepo(party.Owner).Chain(t.Context(), world.VaultID())
	require.NoError(t, err)

	chain := make([]string, 0, len(versions))
	for _, version := range versions {
		chain = append(chain, version.VaultHash)
	}

	rows, err := party.Database.Owner.Query(t.Context(), `
		SELECT seat, own_public_share FROM backup_copies WHERE account_id = $1 AND seat <> $2
		UNION ALL
		SELECT seat, own_public_share FROM backup_pins WHERE account_id = $1 AND seat <> $2`,
		world.Account.ID.UUID(), try.OwnSeat)
	require.NoError(t, err)

	defer rows.Close()

	shares := map[string][][]byte{}

	for rows.Next() {
		var (
			seat  string
			share []byte
		)

		require.NoError(t, rows.Scan(&seat, &share))

		shares[seat] = append(shares[seat], share)
	}

	require.NoError(t, rows.Err())

	return artifact.SuccessorLocal{
		AccountID: try.AccountID, AccountManifestHash: try.ManifestHash, KeyEpoch: try.KeyEpoch,
		TargetHash: try.TargetHash, Seat: try.OwnSeat,
		KeyAttestation: artifact.Signed{
			Canonical: try.KeyAttestation.Canonical, IdentitySignature: try.KeyAttestation.IdentitySignature,
		},
		Chain: chain, Shares: shares,
	}
}

// signedAgain is the key attestation signed, changed by change, signed again
// by party's custodian.
func signedAgain(
	t *testing.T, party *transfertest.Party, signed artifact.Signed, change func(*artifacts.KeyAttestation),
) artifact.Signed {
	t.Helper()

	attestation, err := artifacts.DecodeKeyAttestation(signed.Canonical)
	require.NoError(t, err)

	change(attestation)

	again, err := party.Custodian.SignKeyAttestation(t.Context(), *attestation)
	require.NoError(t, err)

	return again
}

// completed is draft with every holder's acceptance: a final certificate at
// the draft's key epoch.
func completed(
	t *testing.T, world *transfertest.World, draft *artifacts.AccountCertificate,
) *artifacts.AccountCertificate {
	t.Helper()

	final := clone(t, draft)

	for _, holder := range world.Holders() {
		acceptance := &artifacts.CertificateAcceptance{
			Version: artifacts.CertificateAcceptanceVersion, SignerID: holder.ID.UUID(), AccountID: draft.AccountID,
			AccountManifestHash: draft.AccountManifestHash, KeyEpoch: draft.KeyEpoch, CertificateHash: draft.Hash(),
			CreatedAtUnixMs: draft.CreatedAtUnixMs, IdentitySignature: nil,
		}

		signature, err := holder.Custodian.SignCertificateAcceptance(t.Context(),
			domainsigner.CertificateAcceptanceCanonical(acceptance.Canonical()))
		require.NoError(t, err)

		acceptance.IdentitySignature = signature
		final.Acceptances = append(final.Acceptances, acceptance)
	}

	require.True(t, final.Verify(transfertest.Chains()).OK(), "the accepted draft is not a final certificate")

	return final
}

// continuing is draft made to continue final, which is at draft's own key
// epoch: every holder signs its key attestation again for final's key.
func continuing(
	t *testing.T, world *transfertest.World, tested transfertest.Tested, draft, final *artifacts.AccountCertificate,
) *artifacts.AccountCertificate {
	t.Helper()

	next := clone(t, draft)
	next.PreviousCertificateHash = final.Hash()
	next.KeyAttestations = nil

	for _, holder := range world.Holders() {
		rebased := func(attestation *artifacts.KeyAttestation) { attestation.BaseCertificateHash = final.Hash() }
		signed := signedAgain(t, holder, tested.KeyAttestations[holder.ID], rebased)

		attestation, err := artifacts.DecodeKeyAttestation(signed.Canonical)
		require.NoError(t, err)

		attestation.IdentitySignature = signed.IdentitySignature
		next.KeyAttestations = append(next.KeyAttestations, attestation)
	}

	return next
}

// clone is a copy of certificate that shares no memory with it.
func clone(t *testing.T, certificate *artifacts.AccountCertificate) *artifacts.AccountCertificate {
	t.Helper()

	acceptances := make([]artifact.Signed, 0, len(certificate.Acceptances))
	for _, acceptance := range certificate.Acceptances {
		acceptances = append(acceptances, artifact.Signed{
			Canonical: acceptance.Canonical(), IdentitySignature: bytes.Clone(acceptance.IdentitySignature),
		})
	}

	copied, err := artifact.AssembleCertificate(certificate.Canonical(), acceptances)
	require.NoError(t, err)

	return copied
}

func TestAnHonestDraftPasses(t *testing.T) {
	t.Parallel()

	made := judged(t)

	require.NoError(t, artifact.VerifySuccessorDraft(made.base, made.draft, made.local, transfertest.Chains()))
}

// Every local check refuses a draft that differs from the node's own rows
// in what it checks, naming the check.
func TestADraftIsRefusedForEachLocalMismatch(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		change func(made *successorWorld)
		is     error
		names  string
	}{
		{
			name:   "another account",
			change: func(made *successorWorld) { made.local.AccountID = ids.AccountID(uuid.Must(uuid.NewV7())) },
			is:     artifact.ErrManifestMismatch, names: "the try is of",
		},
		{
			name: "another manifest hash",
			change: func(made *successorWorld) {
				made.local.AccountManifestHash = artifact.Hash([]byte("another manifest"))
			},
			is: artifact.ErrManifestMismatch, names: "a manifest other than the try's",
		},
		{
			name:   "another key epoch",
			change: func(made *successorWorld) { made.local.KeyEpoch++ },
			is:     artifact.ErrManifestMismatch, names: "the try runs at",
		},
		{
			name:   "another target",
			change: func(made *successorWorld) { made.local.TargetHash = made.firstHash },
			is:     artifact.ErrManifestMismatch, names: "other than the try's target",
		},
		{
			name:   "a predecessor other than the try's base",
			change: func(made *successorWorld) { made.base = made.final },
			is:     artifact.ErrCertificateInvalid, names: `"successor names its predecessor"`,
		},
		{
			name: "a lineage that is not a start of the chain",
			change: func(made *successorWorld) {
				made.local.Chain = []string{made.firstHash, artifact.Hash([]byte("another version"))}
			},
			is: artifact.ErrManifestMismatch, names: "lineage",
		},
		{
			name:   "the node's own key attestation signed at another instant",
			change: func(made *successorWorld) { made.local.KeyAttestation = made.resigned },
			is:     artifact.ErrManifestMismatch, names: "this signer did not sign",
		},
		{
			name: "another seat's share differing from one of two stored copies",
			change: func(made *successorWorld) {
				made.local.Shares[made.otherSeat] = [][]byte{made.local.Shares[made.otherSeat][0], made.foreign}
			},
			is: artifact.ErrManifestMismatch, names: "differs from one this signer stores",
		},
		{
			name: "another seat's share differing from the pin only",
			change: func(made *successorWorld) {
				stored := made.local.Shares[made.otherSeat][0]
				made.local.Shares[made.otherSeat] = [][]byte{stored, stored, made.foreign}
			},
			is: artifact.ErrManifestMismatch, names: "differs from one this signer stores",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			made := judged(t)
			tc.change(&made)

			err := artifact.VerifySuccessorDraft(made.base, made.draft, made.local, transfertest.Chains())
			require.ErrorIs(t, err, tc.is)
			require.ErrorContains(t, err, tc.names)
		})
	}
}

// A failed check of vks-core is reported by its name, and the refusal
// quotes nothing of either certificate: a draft at the key epoch of the
// final certificate it continues fails "key epoch increases" first.
func TestACoreFailureIsReportedByItsCheckName(t *testing.T) {
	t.Parallel()

	made := judged(t)

	err := artifact.VerifySuccessorDraft(made.final, made.sameEpoch, made.local, transfertest.Chains())
	require.ErrorIs(t, err, artifact.ErrCertificateInvalid)
	require.ErrorContains(t, err, `"key epoch increases"`)

	for _, quoted := range []string{
		made.final.Hash(), made.sameEpoch.Hash(), made.final.Address, hex.EncodeToString(made.final.PublicKey),
		"not after",
	} {
		require.NotContains(t, err.Error(), quoted)
	}
}

// The doors that take an account's first certificate refuse a successor,
// its draft and its final certificate alike, before any check runs.
func TestTheCreationDoorsStillRefuseASuccessor(t *testing.T) {
	t.Parallel()

	made := judged(t)
	local := artifact.Local{
		Vault: made.draft.VaultManifest, AccountID: made.local.AccountID,
		AccountManifestHash: made.local.AccountManifestHash, KeyEpoch: made.local.KeyEpoch,
		PublicKey: made.draft.PublicKey, Address: made.draft.Address, Seat: made.local.Seat,
		KeyAttestation: made.local.KeyAttestation, Chain: made.local.Chain,
	}

	for name, err := range map[string]error{
		"draft":       artifact.VerifyDraftCertificate(made.draft, local, transfertest.Chains()),
		"certificate": artifact.VerifyCertificate(made.draft, local, transfertest.Chains()),
		"final":       artifact.VerifyCertificate(made.final, local, transfertest.Chains()),
	} {
		require.ErrorIs(t, err, artifact.ErrCertificateInvalid, name)
		require.ErrorContains(t, err, "continues an earlier certificate", name)
	}
}
