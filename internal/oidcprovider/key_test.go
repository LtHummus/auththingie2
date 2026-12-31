package oidcprovider

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"math/big"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/lthummus/auththingie2/internal/encryption"
)

func TestKeyID(t *testing.T) {
	// test vectors from https://www.rfc-editor.org/rfc/rfc7638.html#section-3.1
	nBytes, err := base64.RawURLEncoding.DecodeString("0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw")
	require.NoError(t, err)
	eBytes, err := base64.RawURLEncoding.DecodeString("AQAB")
	require.NoError(t, err)

	e := new(big.Int).SetBytes(eBytes)
	n := new(big.Int).SetBytes(nBytes)

	publicKey := &rsa.PublicKey{
		N: n,
		E: int(e.Int64()),
	}

	assert.Equal(t, "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs", keyID(publicKey))
}

func TestSigningKeyRoundTrip(t *testing.T) {
	enc, err := encryption.NewEncryptor(bytes.Repeat([]byte{0x08}, 32))
	require.NoError(t, err)

	original, err := NewSigningKey(RSAKeySizeBits)
	require.NoError(t, err)

	record, err := original.ToKeyRecord(enc)
	require.NoError(t, err)
	assert.NotEmpty(t, record.PrivateKeyBytes)

	restored, err := FromKeyRecord(record, enc)
	require.NoError(t, err)

	assert.Equal(t, original.id, restored.id)
	assert.Equal(t, original.algorithm, restored.algorithm)
	assert.Equal(t, original.createdAt, restored.createdAt)
	assert.True(t, original.publicKey.Equal(restored.publicKey))
	assert.True(t, original.privateKey.Equal(restored.privateKey))
}

func TestSigningKeyWrongEncryptionKey(t *testing.T) {
	enc, err := encryption.NewEncryptor(bytes.Repeat([]byte{3}, 32))
	require.NoError(t, err)

	enc2, err := encryption.NewEncryptor(bytes.Repeat([]byte{2}, 32))
	require.NoError(t, err)

	original, err := NewSigningKey(RSAKeySizeBits)
	require.NoError(t, err)

	record, err := original.ToKeyRecord(enc)
	require.NoError(t, err)

	restored, err := FromKeyRecord(record, enc2)
	assert.Error(t, err)
	assert.Nil(t, restored)
}

func TestPublicPrivateKeyMismatch(t *testing.T) {
	enc, err := encryption.NewEncryptor(bytes.Repeat([]byte{5}, 32))
	require.NoError(t, err)

	first, err := NewSigningKey(RSAKeySizeBits)
	require.NoError(t, err)

	second, err := NewSigningKey(RSAKeySizeBits)
	require.NoError(t, err)

	record, err := first.ToKeyRecord(enc)
	require.NoError(t, err)

	record.PublicKeyBytes, err = x509.MarshalPKIXPublicKey(second.publicKey)
	require.NoError(t, err)

	// if this test fails, buy a lottery ticket
	restored, err := FromKeyRecord(record, enc)
	require.Error(t, err)
	assert.ErrorContains(t, err, "public key does not match")
	assert.Nil(t, restored)
}
