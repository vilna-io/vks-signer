package transferservice_test

import (
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/app/transferservice"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/transfertest"
)

// A kept holder keeps the complete certificate of an account it holds
// active at key epoch 0 in its history whenever the hub sends it, with or
// without a try: the hub sends the base before the manifest, and a draft is
// judged against the history. A certificate that is not the account's own
// stored one is neither verified nor stored.

// basing is a kept holder of the world's account, its transfers composed
// with a history recorder whose chain set counts the addresses it derives,
// and the account's complete certificate as the door hands it over.
type basing struct {
	made      issuing
	transfers *transferservice.Transfers
	derived   *atomic.Int32
	frame     pairing.CertificateFrame
}

func newBasing(t *testing.T) basing {
	t.Helper()

	made := newIssuing(t, transfertest.LayoutTwo)
	derived := new(atomic.Int32)

	params := made.world.TransfersParams(t, made.a)
	params.Recorder = countedHistories(t, made.a, derived)

	return basing{
		made: made, transfers: transfertest.Compose(t, params), derived: derived,
		frame: *transfertest.CertificateFrame(made.world.Account.Certificate),
	}
}

// countedHistories is party's history recorder as the signer process
// composes it, under a chain set that counts into derived.
func countedHistories(t *testing.T, party *transfertest.Party, derived *atomic.Int32) *transferservice.Histories {
	t.Helper()

	histories, err := transferservice.NewHistories(transferservice.HistoriesParams{
		Manager:   postgres.NewManager(party.Worker),
		Vaults:    postgres.NewVaultRepo(party.Worker),
		Versions:  postgres.NewVaultVersionRepo(party.Worker),
		Histories: postgres.NewHistoryRepo(party.Worker),
		Signer:    party.Custodian,
		Chains:    chains(derived),
		Now:       func() time.Time { return time.Now().UTC() },
	})
	require.NoError(t, err)

	return histories
}

// admit stores the kept holder's try at key epoch 1, its base the
// account's certificate.
func (b basing) admit(t *testing.T) {
	t.Helper()

	outcome := admitManifest(t, b.transfers, manifestDoor(b.made.world.Manifest(1), 0))
	require.NotNil(t, outcome.KeyAttestation, "the kept holder's try was not admitted")
}

func (b basing) recordBase(t *testing.T) {
	t.Helper()

	require.NoError(t, b.transfers.RecordHeld(t.Context(), b.made.world.Account.ID, b.frame))
}

// The account's own certificate is verified and kept as one history row
// of it, the complete file included, whatever try the node stores of the
// account: none, as before the hub's manifest, one that starts from it,
// one of another base, or one whose window ended.
func TestAHeldAccountsCertificateIsRecordedWithOrWithoutATry(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		prepare func(t *testing.T, b basing)
	}{
		{name: "no try", prepare: func(*testing.T, basing) {}},
		{name: "a try of the certificate", prepare: func(t *testing.T, b basing) {
			t.Helper()
			b.admit(t)
			require.Equal(t, b.made.world.Account.Certificate.Hash(),
				storedTry(t, b.made.a, b.made.world.Account.ID, 1).BaseCertificateHash)
		}},
		{name: "a try of another base", prepare: func(t *testing.T, b basing) {
			t.Helper()
			b.admit(t)
			exec(t, b.made.a, "UPDATE transfer_tries SET base_certificate_hash = $1 WHERE account_id = $2",
				"sha256:"+strings.Repeat("ab", 32), b.made.world.Account.ID.UUID())
		}},
		{name: "a try whose window ended", prepare: func(t *testing.T, b basing) {
			t.Helper()
			b.admit(t)
			exec(t, b.made.a, "UPDATE transfer_tries SET expires_at = now() - interval '1 second', "+
				"admitted_at = now() - interval '1 hour' WHERE account_id = $1", b.made.world.Account.ID.UUID())
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			b := newBasing(t)
			tc.prepare(t, b)

			b.recordBase(t)

			require.Equal(t, 1, historyRows(t, b.made.a))
			require.Positive(t, b.derived.Load(), "the certificate was stored without being verified")

			certificate := b.made.world.Account.Certificate
			stored, found, err := postgres.NewHistoryRepo(b.made.a.Owner).ByHash(
				t.Context(), b.made.world.Account.ID, certificate.Hash())
			require.NoError(t, err)
			require.True(t, found, "no history row of the account's certificate")
			require.Equal(t, certificate.KeyEpoch, stored.KeyEpoch)
			require.Equal(t, certificate.EncodeFile(), stored.File)
		})
	}
}

// A complete certificate of a held account that is not the account's own
// stored one costs the account's read alone: nothing is verified and
// nothing stored.
func TestACertificateThatIsNotTheHeldOneIsNotRecorded(t *testing.T) {
	t.Parallel()

	b := newBasing(t)
	rebase(t, b.made.world, b.made.a, func(certificate *artifacts.AccountCertificate) {
		certificate.CreatedAtUnixMs++
	})

	b.recordBase(t)

	require.Zero(t, historyRows(t, b.made.a), "a certificate that is not the held one was stored")
	require.Zero(t, b.derived.Load(), "a certificate that is not the held one was verified")
}

// A second delivery of the recorded certificate is a repeat: it is neither
// verified again nor written.
func TestARecordedBaseIsNotRecordedAgain(t *testing.T) {
	t.Parallel()

	b := newBasing(t)
	b.recordBase(t)
	require.Equal(t, 1, historyRows(t, b.made.a))

	derived := b.derived.Load()

	b.recordBase(t)

	require.Equal(t, 1, historyRows(t, b.made.a), "a second delivery wrote a row")
	require.Equal(t, derived, b.derived.Load(), "a recorded base was verified again")
}

// After every holder switched to the final certificate, a kept holder's
// next try starts from it: after a backup round under the certificate, a
// later version gives the new holder's seat to another newcomer, which
// restores it in a try at a later key epoch based on the certificate. The kept holder's manifest of that try is answered
// with a key attestation of origin carried, signed from the node's own
// record of its seat in the certificate without opening the share, and the
// try's draft is judged against the certificate as the history holds it.
func TestANextTryStartsFromTheSwitchedCertificate(t *testing.T) {
	t.Parallel()

	made := newSwitching(t)
	world := made.world

	for _, holder := range world.Holders() {
		requireSwitched(t, made.take(t, holder), made.ownIn(t, holder))
	}

	world.Account.Certificate = made.final
	world.Round(t)
	next := world.RestoreSeatAt(t, made.restoration.New, made.final.KeyEpoch+1)

	transfers, custody := keyWatched(t, world, made.kept)
	outcome, err := transfers.AdmitManifest(t.Context(), world.Admission(next.Manifest, next.AttemptID))
	require.NoError(t, err)

	key := keyAttestationOf(t, world, made.kept, outcome)
	require.Equal(t, artifacts.KeyOriginCarried, key.Origin)
	require.Equal(t, made.final.Hash(), key.BaseCertificateHash)
	require.Equal(t, recordedShareOf(t, made.final, world.SeatOf(t, made.kept)), key.OwnPublicShare)
	require.Equal(t, custodyCalls{signed: 1}, custody.counts(), "the share was opened")

	draft := world.Draft(t, world.Test(t, next))
	require.Equal(t, made.final.Hash(), draft.PreviousCertificateHash)

	accepted, err := world.Transfers(t, made.kept).AcceptDraft(t.Context(), world.Account.ID, draftFrame(draft))
	require.NoError(t, err)
	requireAccepted(t, accepted, draft, made.kept)
}

// A node without an account row takes as its base the current certificate
// of its history, which bases above key epoch 0 now reach: holding the
// account's certificate at key epoch 0 and two siblings of one later
// version, a try names the sibling of the greater key epoch.
func TestANodeWithoutARowTakesTheCurrentHistoryAboveKeyEpochZeroAsItsBase(t *testing.T) {
	t.Parallel()

	made := newSwitching(t)
	world := made.world
	greater := world.Complete(t, world.Draft(t, world.Test(t, world.Later(made.restoration, 2))))
	base := world.Account.Certificate
	joiner := world.Replace(t, made.restoration.Kept[1])

	for _, certificate := range []*artifacts.AccountCertificate{base, made.final, greater} {
		recorded, err := world.Histories(t, joiner).
			Record(t.Context(), world.Account.ID, *transfertest.CertificateFrame(certificate))
		require.NoError(t, err)
		require.Equal(t, transfer.RecordedStored, recorded, "the history refused the certificate at %d",
			certificate.KeyEpoch)
	}

	admission := world.Admission(world.Manifest(greater.KeyEpoch+1), newAttemptID())
	admission.BaseKeyEpoch = null.From(greater.KeyEpoch)

	outcome, err := world.Transfers(t, joiner).AdmitManifest(t.Context(), admission)
	require.NoError(t, err)
	require.Nil(t, outcome.Refusal, "the try was refused")

	try := storedTry(t, joiner, world.Account.ID, greater.KeyEpoch+1)
	require.Equal(t, greater.Hash(), try.BaseCertificateHash)
	require.Equal(t, greater.KeyEpoch, try.BaseKeyEpoch)
}
