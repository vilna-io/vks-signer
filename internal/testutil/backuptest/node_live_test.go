package backuptest_test

import (
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/keyprofile"

	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/infrastructure/cbmpc"
	"github.com/vilna-io/vks-signer/internal/infrastructure/keyprotector"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/backuptest"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
)

// holderNode and newcomerNode are the node variants most of these tests
// take: a holder and a newcomer of a vault in the current shape.
func holderNode() backuptest.NodeVariant {
	return backuptest.NodeVariant{Parties: 3, Shape: backuptest.ShapeCurrent, Seat: backuptest.SeatHolder}
}

func newcomerNode() backuptest.NodeVariant {
	return backuptest.NodeVariant{Parties: 4, Shape: backuptest.ShapeCurrent, Seat: backuptest.SeatNewcomer}
}

// nodeChain is the node's chain of final versions of its vault by hash: the
// first version, and for a newcomer the version it joined at.
func nodeChain(node backuptest.Node) []string {
	chain := []string{node.First.Hash()}
	if node.Joining != nil {
		chain = append(chain, node.Joining.Manifest.Hash())
	}

	return chain
}

// A node of every shape in either seat is the variant it names: its
// certificate passes the full verification under every holder's view and
// the node's own chain, every holder's share is its share of the account's
// key, and the node's database holds what its seat stores.
func TestATemplateNodeIsTheVariantItNames(t *testing.T) {
	t.Parallel()

	shapes := map[string]backuptest.Shape{
		"current": backuptest.ShapeCurrent, "earlier": backuptest.ShapeEarlier, "mixed": backuptest.ShapeMixed,
	}
	seats := map[string]backuptest.NodeVariant{"holder": holderNode(), "newcomer": newcomerNode()}

	for shapeName, shape := range shapes {
		for seatName, seat := range seats {
			t.Run(shapeName+" "+seatName, func(t *testing.T) {
				t.Parallel()

				variant := seat
				variant.Shape = shape
				node := backuptest.CertifiedNode(t, variant)

				require.Len(t, node.Parties, variant.Parties)
				require.Len(t, node.Holders, 3)
				requireVerifiedForEveryHolder(t, node)
				requireSharesOfTheKey(t, node)

				if variant.Seat == backuptest.SeatHolder {
					requireStoredShareOpens(t, node)
				} else {
					requireJoinedWithoutAccount(t, node)
				}
			})
		}
	}
}

func requireVerifiedForEveryHolder(t *testing.T, node backuptest.Node) {
	t.Helper()

	certificate := node.Account.Certificate

	for _, holder := range node.Holders {
		local := artifact.Local{
			Vault:               node.First,
			AccountID:           node.Account.ID,
			AccountManifestHash: node.Account.Manifest.Hash(),
			KeyEpoch:            node.Account.Manifest.KeyEpoch,
			PublicKey:           certificate.PublicKey,
			Address:             certificate.Address,
		}

		if certificate.Version == artifacts.AccountCertificateVersion2 {
			seat, seated := node.First.SeatOf(holder.ID.UUID())
			require.True(t, seated)

			local.Seat, local.KeyAttestation, local.Chain = seat, node.Account.Attested[holder.ID], chainOf(node.First)
		}

		require.NoError(t, artifact.VerifyCertificate(certificate, local, chains()), "party %s", holder.ID)
	}

	require.NoError(t, artifact.VerifyFinalCertificate(certificate, artifact.FinalBinding{
		AccountID: node.Account.ID, Chain: nodeChain(node),
	}, chains()))
}

// requireSharesOfTheKey checks that every holder's share is its share of the
// account's key: the own public share it attested in the second layout, and
// in the first the account's key, which a quorum's shares sign under.
func requireSharesOfTheKey(t *testing.T, node backuptest.Node) {
	t.Helper()

	certificate := node.Account.Certificate
	suite := node.Account.Manifest.Protocol.Suite

	if certificate.Version == artifacts.AccountCertificateVersion2 {
		for _, holder := range node.Holders {
			own, err := holder.Backend.OwnPublicShare(t.Context(), node.Account.Shares[holder.ID])
			require.NoError(t, err)

			attestation, err := artifacts.DecodeKeyAttestation(node.Account.Attested[holder.ID].Canonical)
			require.NoError(t, err)
			require.Equal(t, attestation.OwnPublicShare, own, "party %s holds another share", holder.ID)
		}

		return
	}

	for _, holder := range node.Holders {
		key, err := holder.Backend.PublicKey(t.Context(), suite, node.Account.Shares[holder.ID])
		require.NoError(t, err)
		require.Equal(t, certificate.PublicKey, key, "party %s holds a share of another key", holder.ID)
	}

	digest := sha256.Sum256([]byte(t.Name()))
	signature := backuptest.SignTogether(t, node.Holders[:2], node.First, suite, node.Account.Shares, digest)

	profile, known := keyprofile.For(suite)
	require.True(t, known)
	require.NoError(t, profile.Verify(certificate.PublicKey, digest[:], signature))
}

// requireStoredShareOpens checks that the holder node's active share row
// opens under its own custodian to the share the node's account carries.
func requireStoredShareOpens(t *testing.T, node backuptest.Node) {
	t.Helper()

	handle := postgres.NewHandle(node.Database.Owner)

	row, found, err := postgres.NewMaterialRepo(handle).GetByAccountIDAndKeyEpoch(t.Context(), node.Account.ID, 0)
	require.NoError(t, err)
	require.True(t, found)

	sealed, err := secret.DecodeSealed(row.SealedBytes)
	require.NoError(t, err)

	opened, err := node.Self.Custodian.Material().Open(t.Context(), domainsigner.MaterialBinding{
		AccountID: row.AccountID, KeyEpoch: uint64(row.KeyEpoch), Suite: row.Suite, BackendVersion: row.BackendVersion,
	}, sealed)
	require.NoError(t, err)
	t.Cleanup(opened.Zero)

	require.Equal(t, node.Account.Shares[node.Self.ID].Bytes(), opened.Bytes())
}

// requireJoinedWithoutAccount checks that the newcomer node's current final
// version is the one it joined at and that it holds no account and no share.
func requireJoinedWithoutAccount(t *testing.T, node backuptest.Node) {
	t.Helper()

	require.NotNil(t, node.Joining)

	handle := postgres.NewHandle(node.Database.Owner)

	current, found, err := postgres.NewVaultVersionRepo(handle).CurrentFinal(
		t.Context(), ids.VaultID(node.First.VaultID))
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, node.Joining.Manifest.Hash(), current.VaultHash)

	for _, table := range []string{"accounts", "key_material"} {
		var rows int
		require.NoError(t, node.Database.Owner.QueryRow(t.Context(),
			"SELECT count(*) FROM "+pgx.Identifier{table}.Sanitize()).Scan(&rows))
		require.Zero(t, rows, "a newcomer node holds rows in %s", table)
	}
}

// opaque are the types RequireApart compares by address: the test's own
// database, and the custodians and backends Open makes anew.
func opaque() []reflect.Type {
	return []reflect.Type{
		reflect.TypeFor[*pgtest.Database](),
		reflect.TypeFor[*keyprotector.SignerCustodian](),
		reflect.TypeFor[*keyprotector.APICustodian](),
		reflect.TypeFor[*cbmpc.Backend](),
	}
}

// Two nodes of one variant share no memory and no file: what one test does
// to its node, its shares, certificate, attestations, lineages and master
// key file included, the other's node and the build's files do not see.
func TestTwoNodesOfOneVariantShareNoMemoryAndNoFile(t *testing.T) {
	t.Parallel()

	a := backuptest.CertifiedNode(t, holderNode())
	b := backuptest.CertifiedNode(t, holderNode())

	backuptest.RequireApart(t, a, b, opaque()...)

	runFiles := backuptest.KeyFilesOf(t, holderNode())
	before := fileHashes(t, runFiles)

	for _, share := range a.Account.Shares {
		share.Zero()
	}

	a.Account.Certificate.Acceptances = a.Account.Certificate.Acceptances[:1]
	delete(a.Account.Attested, a.Self.ID)

	newcomer := backuptest.NewParties(t, 1)[0]
	later := backuptest.Successor(t, a.First, a.Holders[:2], newcomer, a.Holders[2].ID)
	require.True(t, backuptest.Knows(a.Holders[0], later.Manifest.Hash()))

	overwrite := make([]byte, 33)
	_, err := rand.Read(overwrite)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(backuptest.KeyFileOf(a.Self), overwrite, 0o600))

	require.NoError(t, artifact.VerifyFinalCertificate(b.Account.Certificate, artifact.FinalBinding{
		AccountID: b.Account.ID, Chain: nodeChain(b),
	}, chains()))
	require.Len(t, b.Account.Certificate.Acceptances, 3)
	require.Contains(t, b.Account.Attested, b.Self.ID)
	require.False(t, backuptest.Knows(b.Holders[0], later.Manifest.Hash()), "node b knows a version node a made")

	for id, share := range b.Account.Shares {
		require.NotEqual(t, make([]byte, len(share.Bytes())), share.Bytes(), "party %s's share is zeroed", id)
	}

	reopened := b.Self.Reopened(t)
	require.Equal(t, b.Self.ID, reopened.ID)
	require.Equal(t, before, fileHashes(t, runFiles), "a test changed the build's master key files")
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

// A node built two hours ago is as admissible as one built now: its account
// manifest passes the node's admission, its first version is still open, its
// certificate verifies, every time it stored is as old as its build, and
// every deadline it stored is still ahead.
func TestATemplateNodeBuiltTwoHoursAgoIsStillAdmissible(t *testing.T) {
	t.Parallel()

	for name, variant := range map[string]backuptest.NodeVariant{"holder": holderNode(), "newcomer": newcomerNode()} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			aTemplateNodeBuiltTwoHoursAgoIsStillAdmissible(t, variant)
		})
	}
}

func aTemplateNodeBuiltTwoHoursAgoIsStillAdmissible(t *testing.T, variant backuptest.NodeVariant) {
	t.Helper()

	node := backuptest.CertifiedNodeBackdated(t, 2*time.Hour, variant)
	now := time.Now()

	require.NoError(t, artifact.CheckAccountManifest(node.Account.Manifest, node.First, now))
	require.Greater(t, node.First.ExpiresAtUnixMs, now.UnixMilli(), "the first version has expired")
	require.NoError(t, artifact.VerifyFinalCertificate(node.Account.Certificate, artifact.FinalBinding{
		AccountID: node.Account.ID, Chain: nodeChain(node),
	}, chains()))
	require.LessOrEqual(t, node.Account.Certificate.CreatedAtUnixMs, now.Add(-2*time.Hour).UnixMilli())

	young := now.Add(-110 * time.Minute)
	stamped := 0

	// The identity's times are the ones a build cannot set back: keyprotector
	// stamps an identity it creates with its own clock.
	wallClock := map[string]bool{"signer_identity.created_at": true, "signer_identity.updated_at": true}

	for _, column := range timestampColumns(t, node.Database) {
		name := column.table + "." + column.name
		if wallClock[name] {
			continue
		}

		// A deadline lies ahead of the build: it must still be ahead now.
		deadline := strings.HasSuffix(column.name, "expires_at")
		bound, condition := young, "%[2]s > $1"

		if deadline {
			bound, condition = now, "%[2]s <= $1"
		}

		var rows, wrong int

		query := fmt.Sprintf("SELECT count(%[2]s), count(*) FILTER (WHERE "+condition+") FROM %[1]s",
			pgx.Identifier{column.table}.Sanitize(), pgx.Identifier{column.name}.Sanitize())
		require.NoError(t, node.Database.Owner.QueryRow(t.Context(), query, bound).Scan(&rows, &wrong))

		if deadline {
			require.Zero(t, wrong, "%s holds a deadline that has passed", name)

			continue
		}

		stamped += rows
		require.Zero(t, wrong, "%s holds a time younger than the build", name)
	}

	require.Positive(t, stamped, "the node stored no time")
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

// What a build keeps of a node for the whole binary holds no share in the
// clear, no custodian, no pool and no backend, whichever seat it stores.
func TestTheKeptNodeHoldsNoOpenShare(t *testing.T) {
	t.Parallel()

	banned := []reflect.Type{
		reflect.TypeFor[mpc.Material](),
		reflect.TypeFor[*keyprotector.SignerCustodian](),
		reflect.TypeFor[*keyprotector.APICustodian](),
		reflect.TypeFor[*keyprotector.MaterialCustodian](),
		reflect.TypeFor[*pgxpool.Pool](),
		reflect.TypeFor[*cbmpc.Backend](),
	}

	for _, variant := range []backuptest.NodeVariant{holderNode(), newcomerNode()} {
		backuptest.RequireHolds(t, backuptest.KeptNodeOf(t, variant), banned...)
	}
}

// The windows the fixture's account manifests and vault versions are made
// with are the longest the node admits, less the minute their creation is
// back-dated by, so a node built once stays admissible for the whole run.
func TestTheFixtureWindowsAreTheLongestTheNodeAdmits(t *testing.T) {
	t.Parallel()

	holder := backuptest.CertifiedNode(t, holderNode())
	newcomer := backuptest.CertifiedNode(t, newcomerNode())

	manifest := holder.Account.Manifest
	first := holder.First
	successor := newcomer.Joining.Manifest

	require.Equal(t, time.Duration(artifact.TransferMaxWindowMs)*time.Millisecond,
		backuptest.AccountWindow+time.Minute)
	require.Equal(t, artifact.TransferMaxWindowMs, manifest.ExpiresAtUnixMs-manifest.CreatedAtUnixMs)
	require.Equal(t, time.Duration(artifacts.RevisionMaxWindowMs)*time.Millisecond,
		backuptest.VersionWindow+time.Minute)
	require.Equal(t, artifacts.RevisionMaxWindowMs, first.ExpiresAtUnixMs-first.CreatedAtUnixMs)
	require.Equal(t, backuptest.VersionWindow.Milliseconds(), successor.ExpiresAtUnixMs-successor.CreatedAtUnixMs)
	require.NoError(t, artifacts.CheckSuccessor(newcomer.First, successor))

	for _, at := range []time.Time{time.Now(), time.Now().Add(29 * 24 * time.Hour)} {
		require.NoError(t, artifact.CheckAccountManifest(manifest, first, at), "at %s", at)
		require.Less(t, at.UnixMilli(), first.ExpiresAtUnixMs, "the first version is closed at %s", at)
		require.Less(t, at.UnixMilli(), successor.ExpiresAtUnixMs, "the successor is closed at %s", at)
	}
}
