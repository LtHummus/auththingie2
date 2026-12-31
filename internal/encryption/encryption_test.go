package encryption

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewEncryptor(t *testing.T) {
	t.Run("happy case", func(t *testing.T) {
		key := bytes.Repeat([]byte{0xab}, 32)
		tc, err := NewEncryptor(key)
		require.NoError(t, err)

		assert.NotNil(t, tc.cipher)
	})

	t.Run("rejects invalid AES keys", func(t *testing.T) {
		key := bytes.Repeat([]byte{0}, 31)
		tc, err := NewEncryptor(key)
		assert.Error(t, err)
		assert.Nil(t, tc)
	})
}

func TestTicketCodecRoundTrip(t *testing.T) {
	tc, err := NewEncryptor(bytes.Repeat([]byte{0xca}, 32))
	require.NoError(t, err)

	t.Run("happy case", func(t *testing.T) {
		encoded := tc.Encrypt([]byte("hello world"), []byte{0})
		require.NoError(t, err)

		det, err := tc.Decrypt(encoded, []byte{0})
		require.NoError(t, err)

		assert.Equal(t, []byte("hello world"), det)
	})

	t.Run("error if aad mismatch", func(t *testing.T) {
		encoded := tc.Encrypt([]byte("hello world"), []byte{0})
		require.NoError(t, err)

		_, err := tc.Decrypt(encoded, []byte{1})
		assert.Error(t, err)
	})

	t.Run("do not cry with small ciphertexts", func(t *testing.T) {
		_, err := tc.Decrypt([]byte{0x00, 0x01, 0x02, 0x03, 0x04, 0x05}, []byte{0})
		require.Error(t, err)
	})

	t.Run("do not accept tampered tickets", func(t *testing.T) {
		encoded := tc.Encrypt([]byte("hello world"), []byte{0})
		require.NoError(t, err)

		encoded[len(encoded)-1] ^= 0xff

		_, err := tc.Decrypt(encoded, []byte{0})
		require.Error(t, err)
	})

	t.Run("incorrect decryption key", func(t *testing.T) {
		tc2, err := NewEncryptor(bytes.Repeat([]byte{0}, 32))
		require.NoError(t, err)

		encoded := tc.Encrypt([]byte{0x00, 0x01}, []byte{0})
		require.NoError(t, err)

		_, err = tc2.Decrypt(encoded, []byte{0})
		require.Error(t, err)
	})

	t.Run("nonce is random every time", func(t *testing.T) {
		plaintext := []byte{0x00, 0x01, 0x02, 0x03}
		aad := []byte{0}
		encoded := tc.Encrypt(plaintext, aad)
		require.NoError(t, err)

		encoded2 := tc.Encrypt(plaintext, aad)
		require.NoError(t, err)

		assert.NotEqual(t, encoded, encoded2)

		dec, err := tc.Decrypt(encoded, aad)
		require.NoError(t, err)

		dec2, err := tc.Decrypt(encoded2, aad)
		require.NoError(t, err)

		assert.Equal(t, plaintext, dec)
		assert.Equal(t, plaintext, dec2)

	})
}
