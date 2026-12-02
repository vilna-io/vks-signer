package rpcsource_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/rpcsource"
)

func TestValidateAcceptsGenericCAIPAndRejectsSecretSyntaxWithoutEcho(t *testing.T) {
	t.Parallel()
	err := rpcsource.Validate("custom:Some_reference", rpcsource.Config{
		Endpoint: "https://user:password@example.test/private?key=secret",
		Headers:  map[string]string{"Authorization": "Bearer secret"},
	})
	require.NoError(t, err)
	for _, config := range []rpcsource.Config{
		{Endpoint: "file:///secret"}, {Endpoint: "https:///secret"},
		{Endpoint: "https://secret.invalid:bad"}, {Endpoint: "https://secret.invalid:65536"},
		{Endpoint: "https://secret.invalid", Headers: map[string]string{"Bad Header": "secret"}},
		{Endpoint: "https://secret.invalid", Headers: map[string]string{"Authorization": "secret\r\nInjected: yes"}},
	} {
		validationErr := rpcsource.Validate("custom:reference", config)
		require.Error(t, validationErr)
		require.NotContains(t, validationErr.Error(), "secret")
	}
	require.Error(t, rpcsource.Validate("not-caip", rpcsource.Config{Endpoint: "https://example.test"}))
}
