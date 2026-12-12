//nolint:testpackage // exercises the unexported deriveTOTP, totpAAD, createIdentity and openIdentity key derivation and sealing.
package keyprotector

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/hkdf"

	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
)

func TestTOTPCustodyBindingAndDestruction(t *testing.T) {
	t.Parallel()
	root := bytes.Repeat([]byte{42}, 32)
	p := newProtector(secret.WrapBuf(bytes.Clone(root)), 1)
	signer := ids.NewSignerID()
	user := ids.NewUserID()
	generation := ids.NewGenerationID()
	custodian, err := p.deriveTOTP(signer)
	require.NoError(t, err)
	expected := make([]byte, 32)
	_, err = io.ReadFull(hkdf.New(sha256.New, root, nil, []byte("vks-signer/auth-totp/v1")), expected)
	require.NoError(t, err)
	require.Equal(t, expected, custodian.key.Bytes())
	second, err := p.deriveTOTP(signer)
	require.NoError(t, err)
	defer second.close()
	require.NoError(t, p.Close())
	require.Nil(t, p.master)
	binding := auth.TOTPBinding{SignerID: signer, UserID: user, GenerationID: generation}
	sealed, err := custodian.SealTOTP(t.Context(), binding, []byte("secret"))
	require.NoError(t, err)
	other, err := custodian.SealTOTP(t.Context(), binding, []byte("secret"))
	require.NoError(t, err)
	require.NotEqual(t, sealed, other)
	require.Equal(t, byte(1), sealed[0])
	require.Len(t, sealed, 1+24+6+16)
	plain, err := second.OpenTOTP(t.Context(), binding, sealed)
	require.NoError(t, err)
	require.Equal(t, []byte("secret"), plain.Bytes())
	plain.Zero()
	for _, changed := range []auth.TOTPBinding{
		{SignerID: ids.SignerID(uuid.New()), UserID: user, GenerationID: generation},
		{SignerID: signer, UserID: ids.UserID(uuid.New()), GenerationID: generation},
		{SignerID: signer, UserID: user, GenerationID: ids.GenerationID(uuid.New())},
	} {
		_, err = custodian.OpenTOTP(t.Context(), changed, sealed)
		require.Error(t, err)
	}
	for _, bad := range [][]byte{nil, {1}, {2}, append([]byte{2}, sealed[1:]...), sealed[:len(sealed)-1]} {
		_, err = custodian.OpenTOTP(t.Context(), binding, bad)
		require.Error(t, err)
	}
	var aad []byte
	for _, s := range []string{"vks-signer/auth-totp/v1", signer.String(), user.String(), generation.String(), "1"} {
		aad = binary.BigEndian.AppendUint32(aad, uint32(len(s)))
		aad = append(aad, s...)
	}
	require.Equal(t, aad, totpAAD(binding))
	retained := custodian.key.Bytes()
	custodian.close()
	require.Equal(t, make([]byte, 32), retained)
	_, err = custodian.SealTOTP(t.Context(), binding, []byte("secret"))
	require.Error(t, err)
	_, err = custodian.OpenTOTP(t.Context(), binding, sealed)
	require.Error(t, err)
}

func TestAPICustodyDestroysBroadCapabilitiesBeforeReturning(t *testing.T) {
	t.Parallel()
	p := newProtector(secret.WrapBuf(bytes.Repeat([]byte{42}, 32)), 1)
	bundle, err := createIdentity(p)
	require.NoError(t, err)
	metadata, keys, err := openIdentity(p, bundle)
	require.NoError(t, err)
	root := p.master.Bytes()
	encryption := keys.encryption.Bytes()
	api, err := restrictAPICustody(p, metadata, keys)
	require.NoError(t, err)
	require.Equal(t, make([]byte, len(root)), root)
	require.Equal(t, make([]byte, len(encryption)), encryption)
	require.Nil(t, p.master)
	require.Nil(t, api.keys.encryption)
	binding := auth.TOTPBinding{
		SignerID:     bundle.SignerID,
		UserID:       ids.UserID(uuid.New()),
		GenerationID: ids.GenerationID(uuid.New()),
	}
	capability := api.TOTPProtector()
	sealed, err := capability.SealTOTP(t.Context(), binding, []byte("secret"))
	require.NoError(t, err)
	require.NoError(t, api.Close(t.Context()))
	_, err = capability.OpenTOTP(t.Context(), binding, sealed)
	require.Error(t, err)
}
