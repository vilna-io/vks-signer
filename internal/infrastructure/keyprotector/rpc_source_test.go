//nolint:testpackage // exercises the unexported Protector.deriveRPCSource and sealConfigBytes key derivation.
package keyprotector

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/rpcsource"
)

func TestRPCSourcePurposeAndBinding(t *testing.T) {
	t.Parallel()
	directory := t.TempDir()
	require.NoError(t, os.Chmod(directory, 0o700))
	path := filepath.Join(directory, "master")
	require.NoError(t, Create(path))
	root, err := Open(path)
	require.NoError(t, err)
	signerID := ids.SignerID(uuid.New())
	protector, err := root.deriveRPCSource(signerID)
	require.NoError(t, err)
	defer protector.close()
	require.NoError(t, root.Close())
	binding := rpcsource.Binding{SignerID: signerID, ChainGID: "bip122:000000000019d6689c085ae165831e93",
		SourceID: ids.RPCSourceID(uuid.New())}
	config := rpcsource.Config{
		Endpoint: "https://secret.invalid",
		Headers:  map[string]string{"Authorization": "secret"},
	}
	sealed, err := protector.SealRPCSource(t.Context(), binding, config)
	require.NoError(t, err)
	require.False(t, bytes.Contains(sealed, []byte("secret")))
	config.Headers["Authorization"] = "changed"
	opened, err := protector.OpenRPCSource(t.Context(), binding, sealed)
	require.NoError(t, err)
	require.Equal(t, config.Endpoint, opened.Endpoint)
	require.Equal(t, "secret", opened.Headers["Authorization"])
	opened.Headers["Authorization"] = "mutated"
	reopened, err := protector.OpenRPCSource(t.Context(), binding, sealed)
	require.NoError(t, err)
	require.Equal(t, "secret", reopened.Headers["Authorization"])
	handWritten := []byte(`{"endpoint":"https://secret.invalid","headers":{"Authorization":"secret"}}`)
	handWrittenSealed, err := protector.sealConfigBytes(t.Context(), binding, handWritten)
	require.NoError(t, err)
	handWrittenOpened, err := protector.OpenRPCSource(t.Context(), binding, handWrittenSealed)
	require.NoError(t, err)
	require.Equal(t, "secret", handWrittenOpened.Headers["Authorization"])
	changedSource := binding
	changedSource.SourceID = ids.RPCSourceID(uuid.New())
	changedChain := binding
	changedChain.ChainGID = "eip155:1"
	changedSigner := binding
	changedSigner.SignerID = ids.SignerID(uuid.New())
	for _, changed := range []rpcsource.Binding{changedSource, changedChain, changedSigner} {
		_, openErr := protector.OpenRPCSource(t.Context(), changed, sealed)
		require.Error(t, openErr)
	}
	protector.close()
	_, err = protector.OpenRPCSource(t.Context(), binding, sealed)
	require.Error(t, err)
}

// A decrypted config that is not valid JSON must not carry a piece of the
// credential into the error: encoding/json quotes the byte it stopped at.
func TestOpenRPCSourceDecodeFailureQuotesNoPlaintext(t *testing.T) {
	t.Parallel()
	directory := t.TempDir()
	require.NoError(t, os.Chmod(directory, 0o700))
	path := filepath.Join(directory, "master")
	require.NoError(t, Create(path))
	root, err := Open(path)
	require.NoError(t, err)
	signerID := ids.SignerID(uuid.New())
	protector, err := root.deriveRPCSource(signerID)
	require.NoError(t, err)
	defer protector.close()
	require.NoError(t, root.Close())
	binding := rpcsource.Binding{SignerID: signerID, ChainGID: "bip122:000000000019d6689c085ae165831e93",
		SourceID: ids.RPCSourceID(uuid.New())}
	sealed, err := protector.sealConfigBytes(t.Context(), binding, []byte(`{"endpoint":Zhttps://x.invalid}`))
	require.NoError(t, err)

	_, err = protector.OpenRPCSource(t.Context(), binding, sealed)

	require.ErrorIs(t, err, errRPCSourceCustody)
	require.NotContains(t, err.Error(), "'Z'")
}
