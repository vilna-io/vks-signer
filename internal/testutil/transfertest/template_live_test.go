package transfertest_test

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"

	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/infrastructure/cbmpc"
	"github.com/vilna-io/vks-signer/internal/infrastructure/keyprotector"
	"github.com/vilna-io/vks-signer/internal/testutil/backuptest"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
	"github.com/vilna-io/vks-signer/internal/testutil/transfertest"
)

// worldParties is how many parties NewWorld's world has.
const worldParties = 3

// Two worlds of one variant share no memory and no file: what the build
// keeps holds no open share, custodian, pool or backend and no bytes of a
// share or a master key file; a walk of both finds no memory reachable from
// both, before one test changes its world and after; and what that test
// does, a replaced holder, a round started, an edited certificate, a party's
// identity key changed in place and an overwritten master key file, the
// other's world and the build's files do not see, and the other still runs
// a round.
func TestTwoWorldsOfOneVariantShareNoMemoryAndNoFile(t *testing.T) {
	t.Parallel()

	a := transfertest.NewWorld(t, backuptest.AnyTwo, transfertest.LayoutTwo)
	b := transfertest.NewWorld(t, backuptest.AnyTwo, transfertest.LayoutTwo)

	runFiles := transfertest.KeyFilesOfWorld(t, worldParties, backuptest.AnyTwo, transfertest.LayoutTwo)
	requireKeptWorldHoldsNoSecret(t, a, runFiles)

	requireApart(t, a, b)

	before := fileHashes(t, runFiles)
	changed := a.Parties[0].ID
	untouched := stateOf(t, b, changed)

	a.Replace(t, a.Parties[len(a.Parties)-1])
	a.RoundStart(t)

	a.Account.Certificate.Acceptances = a.Account.Certificate.Acceptances[:1]
	a.Parties[0].Identity.IdentityPublicKey[0] ^= 1

	overwrite := make([]byte, 33)
	_, err := rand.Read(overwrite)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(a.Parties[0].KeyFile(), overwrite, 0o600))

	require.NotEqual(t, untouched, stateOf(t, a, changed), "world a is as it was, so nothing tests world b")
	require.Equal(t, before, fileHashes(t, runFiles), "a test changed the build's master key files")
	require.Equal(t, untouched, stateOf(t, b, changed), "world b changed with world a")

	b.Round(t)
	requireApart(t, a, b)
}

// requireApart walks a and b for memory reachable from both, comparing the
// databases, pools, custodians and backends each test opens by address.
func requireApart(t *testing.T, a, b *transfertest.World) {
	t.Helper()

	backuptest.RequireApart(t, a, b,
		reflect.TypeFor[*pgtest.Database](),
		reflect.TypeFor[*pgxpool.Pool](),
		reflect.TypeFor[*keyprotector.SignerCustodian](),
		reflect.TypeFor[*keyprotector.APICustodian](),
		reflect.TypeFor[*cbmpc.Backend](),
	)
}

// worldState is what a test can change of a world: how many parties it
// made, its current version, its lineage, the time of its last round id,
// its certificate's acceptances, and a copy of the identity key its
// directory answers for one signer, the party's own key.
type worldState struct {
	parties     int
	current     string
	lineage     []string
	minted      time.Time
	acceptances int
	answered    []byte
}

func stateOf(t *testing.T, world *transfertest.World, signer ids.SignerID) worldState {
	t.Helper()

	answered, err := world.Directory().ResolveSigners(t.Context(), []ids.SignerID{signer})
	require.NoError(t, err)
	require.Len(t, answered, 1)

	return worldState{
		parties: len(world.Parties), current: world.Current.Hash(), lineage: transfertest.LineageOf(world),
		minted: transfertest.MintedOf(world), acceptances: len(world.Account.Certificate.Acceptances),
		answered: bytes.Clone(answered[0].IdentityPublicKey),
	}
}

// requireKeptWorldHoldsNoSecret checks that what the build of NewWorld's
// variant keeps for the binary holds no share in the clear, no custodian,
// pool, database or backend, and no bytes of any holder's share, which world
// opened, or of any party's master key file in files.
func requireKeptWorldHoldsNoSecret(t *testing.T, world *transfertest.World, files []string) {
	t.Helper()

	kept := transfertest.KeptWorldOf(t, worldParties, backuptest.AnyTwo, transfertest.LayoutTwo)

	backuptest.RequireHolds(t, kept,
		reflect.TypeFor[mpc.Material](),
		reflect.TypeFor[*keyprotector.SignerCustodian](),
		reflect.TypeFor[*keyprotector.APICustodian](),
		reflect.TypeFor[*keyprotector.MaterialCustodian](),
		reflect.TypeFor[*pgxpool.Pool](),
		reflect.TypeFor[*pgtest.Database](),
		reflect.TypeFor[*cbmpc.Backend](),
	)

	secrets := make([][]byte, 0, len(world.Account.Shares)+len(files))
	for _, share := range world.Account.Shares {
		secrets = append(secrets, share.Bytes())
	}

	for _, file := range files {
		key, err := os.ReadFile(file)
		require.NoError(t, err)
		t.Cleanup(func() { clear(key) })

		secrets = append(secrets, key)
	}

	require.Equal(t, 2*worldParties, len(secrets), //nolint:testifylint // require.Len prints the secrets.
		"a share or a key file is missing from the secrets looked for")
	backuptest.RequireNoBytes(t, kept, secrets...)
}

func fileHashes(t *testing.T, files []string) [][sha256.Size]byte {
	t.Helper()

	hashes := make([][sha256.Size]byte, 0, len(files))

	for _, file := range files {
		content, err := os.ReadFile(file)
		require.NoError(t, err)

		hashes = append(hashes, sha256.Sum256(content))
		clear(content)
	}

	return hashes
}

// A world reopened from its template holds the state its build made and no
// transfer: on every party's copy, no try, restored share, self-test or
// self-test count, which outlives its try, and exactly one backup round of
// the account, confirmed.
func TestATemplateWorldHoldsNoTransferState(t *testing.T) {
	t.Parallel()

	for name, layout := range map[string]transfertest.Layout{
		"a second-layout world": transfertest.LayoutTwo, "a first-layout world": transfertest.LayoutOne,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			world := transfertest.NewWorld(t, backuptest.AnyTwo, layout)

			for _, party := range world.Parties {
				for _, table := range []string{
					"transfer_tries", "restored_shares", "transfer_self_tests", "transfer_self_test_counts",
				} {
					var rows int
					require.NoError(t, party.Database.Owner.QueryRow(t.Context(),
						"SELECT count(*) FROM "+pgx.Identifier{table}.Sanitize()).Scan(&rows))
					require.Zero(t, rows, "party %s holds rows in %s", party.ID, table)
				}

				var rounds, confirmed int
				require.NoError(t, party.Database.Owner.QueryRow(t.Context(), `
					SELECT count(*), count(*) FILTER (WHERE account_id = $1 AND state = 'confirmed')
					FROM backup_rounds`, world.Account.ID.UUID()).Scan(&rounds, &confirmed))
				require.Equal(t, 1, rounds, "party %s holds another number of rounds than one", party.ID)
				require.Equal(t, 1, confirmed, "party %s holds no confirmed round of the account", party.ID)
			}
		})
	}
}

// A world built two hours ago transfers as one built now: its account
// manifest passes the node's admission, every time its parties stored is as
// old as its build, and a round, a replacement with its restore, the
// try's self-tests and the completed certificate all pass.
func TestAWorldBuiltTwoHoursAgoStillTransfers(t *testing.T) {
	t.Parallel()

	world := transfertest.NewWorldBackdated(t, 2*time.Hour, worldParties, backuptest.AnyTwo, transfertest.LayoutTwo)
	now := time.Now()

	require.NoError(t, artifact.CheckAccountManifest(world.Account.Manifest, world.First, now))

	young := now.Add(-110 * time.Minute)

	for _, party := range world.Parties {
		requireAsOldAsTheBuild(t, party, young, now)
	}

	world.Round(t)

	tested := world.Test(t, world.RestoreSeat(t, world.Parties[len(world.Parties)-1]))
	world.Complete(t, world.Draft(t, tested))
}

// requireAsOldAsTheBuild checks that every time party's copy holds is no
// younger than young, every deadline it holds is after now, and its
// identity's times are the identity's own creation time: keyprotector
// stamps an identity it creates with its own clock, which a build cannot
// set back, and the node stores that time.
func requireAsOldAsTheBuild(t *testing.T, party *transfertest.Party, young, now time.Time) {
	t.Helper()

	identityMade := time.UnixMilli(party.Identity.CreatedAtUnixMs).UTC()
	wallClock := map[string]bool{"signer_identity.created_at": true, "signer_identity.updated_at": true}

	for _, column := range timestampColumns(t, party.Database) {
		name := column.table + "." + column.name

		switch {
		case wallClock[name]:
			identity := countWhere(t, party.Database, column, "%[2]s <> $1", identityMade)
			require.Positive(t, identity.rows, "party %s stored no identity", party.ID)
			require.Zero(t, identity.meeting, "%s of party %s is not the identity's own creation time", name, party.ID)
		case strings.HasSuffix(column.name, "expires_at"):
			passed := countWhere(t, party.Database, column, "%[2]s <= $1", now)
			require.Zero(t, passed.meeting, "%s of party %s holds a deadline that has passed", name, party.ID)
		default:
			younger := countWhere(t, party.Database, column, "%[2]s > $1", young)
			require.Zero(t, younger.meeting, "%s of party %s holds a time younger than the build", name, party.ID)
		}
	}
}

// counted is how many rows of a table hold a value in a column, and how many
// of those meet a condition.
type counted struct{ rows, meeting int }

// countWhere is how many rows of column's table hold a value in it, and how
// many meet condition (a format with the table as %[1]s and the column as
// %[2]s) at argument.
func countWhere(
	t *testing.T, database *pgtest.Database, column timestampColumn, condition string, argument time.Time,
) counted {
	t.Helper()

	var count counted

	query := fmt.Sprintf("SELECT count(%[2]s), count(*) FILTER (WHERE "+condition+") FROM %[1]s",
		pgx.Identifier{column.table}.Sanitize(), pgx.Identifier{column.name}.Sanitize())
	require.NoError(t, database.Owner.QueryRow(t.Context(), query, argument).Scan(&count.rows, &count.meeting))

	return count
}

type timestampColumn struct{ table, name string }

func timestampColumns(t *testing.T, database *pgtest.Database) []timestampColumn {
	t.Helper()

	rows, err := database.Owner.Query(t.Context(), `
		SELECT table_name, column_name FROM information_schema.columns
		WHERE table_schema = 'public' AND data_type IN ('timestamp with time zone', 'timestamp without time zone')
		ORDER BY table_name, column_name`)
	require.NoError(t, err)

	columns, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (timestampColumn, error) {
		var column timestampColumn

		return column, row.Scan(&column.table, &column.name)
	})
	require.NoError(t, err)
	require.NotEmpty(t, columns)

	return columns
}

// A world of a rule of the test's own is not one a world is built once for:
// it is built for the test alone, through every ceremony, so a test that
// builds its own state gets it and is not refused.
func TestAnUnrecognisedRuleTakesTheRealPath(t *testing.T) {
	t.Parallel()
	pgtest.RealPath(t)

	rule := func(parties []backuptest.Party) accessrule.Rule { return backuptest.AnyTwo(slices.Clone(parties)) }
	transfertest.NewWorldOf(t, worldParties, rule, transfertest.LayoutTwo).Round(t)
}
