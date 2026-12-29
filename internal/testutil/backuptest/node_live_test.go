package backuptest_test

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
	"github.com/vilna-io/vks-core/artifacts"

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
	// The layouts each shape names: its first version's and its
	// certificate's.
	layouts := map[backuptest.Shape][2]uint64{
		backuptest.ShapeCurrent: {artifacts.VaultManifestVersion2, artifacts.AccountCertificateVersion2},
		backuptest.ShapeEarlier: {artifacts.VaultManifestVersion1, artifacts.AccountCertificateVersion1},
		backuptest.ShapeMixed:   {artifacts.VaultManifestVersion1, artifacts.AccountCertificateVersion2},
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
				made := [2]uint64{node.First.Version, node.Account.Certificate.Version}
				require.Equal(t, layouts[shape], made,
					"the %s shape made its first version and certificate in other layouts", shapeName)
				requireVerifiedForEveryHolder(t, node)

				if variant.Seat == backuptest.SeatHolder {
					requireStoredShareOpens(t, node)
				} else {
					requireJoinedWithoutAccount(t, node)
				}

				requireSharesOfTheKey(t, node)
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

// requireSharesOfTheKey checks that every holder's share is its own share of
// the account's key: in the second layout the own public share it attested;
// in the first, the account's key read from every holder's share, and two
// signatures, by the first two holders and by the last two, each with the
// share under its id. A share of another key fails the first check, and a
// share under another holder's id a signing.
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

	// Two signings, so that every holder signs with the share under its id
	// at least once.
	digest := sha256.Sum256([]byte(t.Name()))
	backuptest.SignTogether(t, node.Holders[:2], node.First, suite, node.Account.Shares, digest)
	backuptest.SignTogether(t, node.Holders[1:], node.First, suite, node.Account.Shares, digest)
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

	// Compared without printing: a failure must not write a share out.
	require.True(t, bytes.Equal(node.Account.Shares[node.Self.ID].Bytes(), opened.Bytes()),
		"the node's account carries another share than its row")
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
	require.True(t, found, "the newcomer node has no final version")
	require.Equal(t, node.Joining.Manifest.Hash(), current.VaultHash, "the newcomer node is final at another version")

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

// Two nodes of one variant share no memory and no file, in either seat: what
// one test does to its node, its shares, certificate, attestations, lineages,
// invitations and master key file included, the other's node and the build's
// files do not see, and a walk of both finds no memory reachable from both.
func TestTwoNodesOfOneVariantShareNoMemoryAndNoFile(t *testing.T) {
	t.Parallel()

	for name, variant := range map[string]backuptest.NodeVariant{"holder": holderNode(), "newcomer": newcomerNode()} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			twoNodesOfOneVariantShareNoMemoryAndNoFile(t, variant)
		})
	}
}

func twoNodesOfOneVariantShareNoMemoryAndNoFile(t *testing.T, variant backuptest.NodeVariant) {
	t.Helper()

	a := backuptest.CertifiedNode(t, variant)
	b := backuptest.CertifiedNode(t, variant)

	runFiles := backuptest.KeyFilesOf(t, variant)
	before := fileHashes(t, runFiles)

	for _, share := range a.Account.Shares {
		share.Zero()
	}

	a.Account.Certificate.Acceptances = a.Account.Certificate.Acceptances[:1]
	delete(a.Account.Attested, a.Holders[0].ID)

	// The holder node's parties are all holders, so a party of the test's own
	// takes the seat; the newcomer node is invited again, to the next version.
	newcomer := a.Self
	if variant.Seat == backuptest.SeatHolder {
		newcomer = backuptest.NewParties(t, 1)[0]
	}

	later := backuptest.Successor(t, a.First, a.Holders[:2], newcomer, a.Holders[2].ID).Manifest.Hash()
	require.True(t, backuptest.Knows(a.Holders[0], later))

	overwrite := make([]byte, 33)
	_, err := rand.Read(overwrite)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(backuptest.KeyFileOf(a.Self), overwrite, 0o600))

	// B's full verification needs every acceptance A cut.
	require.NoError(t, artifact.VerifyFinalCertificate(b.Account.Certificate, artifact.FinalBinding{
		AccountID: b.Account.ID, Chain: nodeChain(b),
	}, chains()), "node b's certificate changed with node a's")
	require.Contains(t, b.Account.Attested, b.Holders[0].ID, "node b lost the attestation node a deleted")

	if variant.Seat == backuptest.SeatNewcomer {
		require.False(t, backuptest.Invited(b.Self, later), "node b is invited to a version node a was")
	}

	require.False(t, backuptest.Knows(b.Holders[0], later), "node b knows a version node a made")

	for id, share := range b.Account.Shares {
		zeroed := !slices.ContainsFunc(share.Bytes(), func(octet byte) bool { return octet != 0 })
		require.False(t, zeroed, "party %s's share is zeroed", id)
	}

	require.Equal(t, before, fileHashes(t, runFiles), "a test changed the build's master key files")

	reopened := b.Self.Reopened(t)
	require.Equal(t, b.Self.ID, reopened.ID)

	backuptest.RequireApart(t, a, b, opaque()...)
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

	young := now.Add(-110 * time.Minute)

	for name, made := range artifactTimes(node) {
		require.LessOrEqual(t, made, young.UnixMilli(), "%s is younger than the build", name)
	}

	// The identity's times are the ones a build cannot set back: keyprotector
	// stamps an identity it creates with its own clock, and the node stores
	// that time.
	identityMade := time.UnixMilli(node.Self.Identity.CreatedAtUnixMs).UTC()
	wallClock := map[string]bool{"signer_identity.created_at": true, "signer_identity.updated_at": true}

	for _, column := range timestampColumns(t, node.Database) {
		name := column.table + "." + column.name

		switch {
		case wallClock[name]:
			identity := countWhere(t, node.Database, column, "%[2]s <> $1", identityMade)
			require.Positive(t, identity.rows, "the node stored no identity")
			require.Zero(t, identity.meeting, "%s is not the identity's own creation time", name)
		case strings.HasSuffix(column.name, "expires_at"):
			// A deadline lies ahead of the build: it must still be ahead now.
			passed := countWhere(t, node.Database, column, "%[2]s <= $1", now)
			require.Zero(t, passed.meeting, "%s holds a deadline that has passed", name)
		default:
			younger := countWhere(t, node.Database, column, "%[2]s > $1", young)
			require.Zero(t, younger.meeting, "%s holds a time younger than the build", name)
		}
	}
}

// artifactTimes is every time the node's artifacts carry, by where it is:
// the manifests', the certificate's and every attestation's and acceptance's
// in it, and every vault decision's in the lineages.
func artifactTimes(node backuptest.Node) map[string]int64 {
	certificate := node.Account.Certificate
	times := map[string]int64{
		"the account manifest":  node.Account.Manifest.CreatedAtUnixMs,
		"the first version":     node.First.CreatedAtUnixMs,
		"the certificate":       certificate.CreatedAtUnixMs,
		"the certified version": certificate.VaultManifest.CreatedAtUnixMs,
	}

	for i, attestation := range certificate.KeyAttestations {
		times[fmt.Sprintf("key attestation %d", i)] = attestation.CreatedAtUnixMs
	}

	for i, attestation := range certificate.DKGAttestations {
		times[fmt.Sprintf("key generation attestation %d", i)] = attestation.CreatedAtUnixMs
	}

	for i, test := range certificate.ActivationTests {
		for j, attestation := range test.Attestations {
			times[fmt.Sprintf("activation test %d attestation %d", i, j)] = attestation.CreatedAtUnixMs
		}
	}

	for i, acceptance := range certificate.Acceptances {
		times[fmt.Sprintf("certificate acceptance %d", i)] = acceptance.CreatedAtUnixMs
	}

	lineage := slices.Clone(certificate.Lineage)
	if node.Joining != nil {
		times["the joined version"] = node.Joining.Manifest.CreatedAtUnixMs
		lineage = append(lineage, *node.Joining)
	}

	for i, entry := range lineage {
		for j, decision := range entry.Acceptances {
			times[fmt.Sprintf("lineage entry %d decision %d", i, j)] = decision.Acceptance.DecidedAtUnixMs
		}
	}

	return times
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

// What a build keeps of a node for the whole binary holds no share in the
// clear, no custodian, no pool and no backend, whichever seat it stores, and
// no bytes of any holder's share or of any party's master key file.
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
		kept := backuptest.KeptNodeOf(t, variant)
		backuptest.RequireHolds(t, kept, banned...)

		node := backuptest.CertifiedNode(t, variant)
		secrets := make([][]byte, 0, len(node.Account.Shares)+len(node.Parties))

		for _, share := range node.Account.Shares {
			secrets = append(secrets, share.Bytes())
		}

		for _, file := range backuptest.KeyFilesOf(t, variant) {
			key, err := os.ReadFile(file)
			require.NoError(t, err)
			t.Cleanup(func() { clear(key) })

			secrets = append(secrets, key)
		}

		backuptest.RequireNoBytes(t, kept, secrets...)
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

	// Successor checks the successor's window against the product's rule
	// (artifacts.CheckSuccessor) when it makes it, so a node holds no
	// successor that rule refuses; what is left to check is its length.
	for _, at := range []time.Time{time.Now(), time.Now().Add(29 * 24 * time.Hour)} {
		require.NoError(t, artifact.CheckAccountManifest(manifest, first, at), "at %s", at)
		require.Less(t, at.UnixMilli(), first.ExpiresAtUnixMs, "the first version is closed at %s", at)
		require.Less(t, at.UnixMilli(), successor.ExpiresAtUnixMs, "the successor is closed at %s", at)
	}

	require.Equal(t, time.Duration(artifact.TransferMaxWindowMs)*time.Millisecond,
		backuptest.AccountWindow+time.Minute, "the account window is not the transfer's bound less a minute")
	require.Equal(t, artifact.TransferMaxWindowMs, manifest.ExpiresAtUnixMs-manifest.CreatedAtUnixMs,
		"the account manifest's window is not the transfer's bound")
	require.Equal(t, time.Duration(artifacts.RevisionMaxWindowMs)*time.Millisecond,
		backuptest.VersionWindow+time.Minute, "the version window is not the replacement's bound less a minute")
	require.Equal(t, artifacts.RevisionMaxWindowMs, first.ExpiresAtUnixMs-first.CreatedAtUnixMs,
		"the first version's window is not the replacement's bound")
	require.Equal(t, backuptest.VersionWindow.Milliseconds(), successor.ExpiresAtUnixMs-successor.CreatedAtUnixMs,
		"the successor's window is not the version window")
}
