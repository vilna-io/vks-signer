package postgres_test

import (
	"bytes"
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/rpcsource"
	"github.com/vilna-io/vks-signer/internal/infrastructure/keyprotector"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
)

func TestRPCSourcePersistenceAPIOnlyAndRestartBinding(t *testing.T) {
	t.Parallel()
	testDB := newTestDatabase(t)
	apiPool := connectAsRole(t, testDB.adminDSN, testDB.name, apiRole)
	workerPool := connectAsRole(t, testDB.adminDSN, testDB.name, signerRole)
	identityStore := postgres.NewIdentityRepo(postgres.NewDatabase(workerPool))
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0o700))
	worker, err := keyprotector.OpenSigner(t.Context(), dir, identityStore)
	require.NoError(t, err)
	identity, err := worker.Metadata(t.Context())
	require.NoError(t, err)
	require.NoError(t, worker.Close(t.Context()))
	apiIdentity := postgres.NewIdentityRepo(postgres.NewDatabase(apiPool))
	custody, err := keyprotector.OpenAPI(t.Context(), dir, apiIdentity)
	require.NoError(t, err)
	id, err := ids.NewRPCSourceID()
	require.NoError(t, err)
	binding := rpcsource.Binding{SignerID: identity.SignerID, ChainGID: "custom:Network", SourceID: id}
	plain := rpcsource.Config{
		Endpoint: "https://user:secret@example.test/key?token=secret",
		Headers:  map[string]string{"Authorization": "Bearer secret"},
	}
	sealed, err := custody.RPCSourceProtector().SealRPCSource(t.Context(), binding, plain)
	require.NoError(t, err)
	repo := postgres.NewRPCSourceRepo(postgres.NewDatabase(apiPool))
	sourceMetadata := rpcsource.Metadata{ChainGID: binding.ChainGID, SourceID: id}
	require.NoError(
		t,
		repo.Replace(
			t.Context(),
			rpcsource.Source{
				Metadata:         sourceMetadata,
				ConfigCiphertext: sealed,
			},
		),
	)
	metadata, err := repo.List(t.Context())
	require.NoError(t, err)
	require.Len(t, metadata, 1)
	require.Equal(t, id, metadata[0].SourceID)
	row, configured, err := repo.Get(t.Context(), binding.ChainGID)
	require.NoError(t, err)
	require.True(t, configured)
	require.False(t, bytes.Contains(row.ConfigCiphertext, []byte("secret")))
	require.NoError(t, custody.Close(t.Context()))
	custody, err = keyprotector.OpenAPI(t.Context(), dir, apiIdentity)
	require.NoError(t, err)
	defer func() { require.NoError(t, custody.Close(t.Context())) }()
	opened, err := custody.RPCSourceProtector().OpenRPCSource(t.Context(), binding, row.ConfigCiphertext)
	require.NoError(t, err)
	require.Equal(t, plain, opened)
	changed := binding
	changed.ChainGID = "eip155:1"
	_, err = custody.RPCSourceProtector().OpenRPCSource(t.Context(), changed, row.ConfigCiphertext)
	require.Error(t, err)
	for _, statement := range []string{"SELECT * FROM rpc_sources", "DELETE FROM rpc_sources", "INSERT INTO rpc_sources VALUES ('eip155:1',gen_random_uuid(),'x')", "UPDATE rpc_sources SET config_ciphertext='x'"} {
		_, err = workerPool.Exec(t.Context(), statement)
		require.Equal(t, "42501", postgresCode(t, err))
	}
	require.NoError(t, repo.Delete(t.Context(), binding.ChainGID))
	require.NoError(t, repo.Delete(t.Context(), binding.ChainGID))
}
