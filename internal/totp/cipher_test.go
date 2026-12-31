package totp

import (
	"bytes"
	"encoding/base64"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewTicketCodec(t *testing.T) {
	t.Run("happy case", func(t *testing.T) {
		key := bytes.Repeat([]byte{0xab}, 32)
		tc, err := NewTicketCodec(key)
		require.NoError(t, err)

		assert.NotNil(t, tc.encryptor)
	})

	t.Run("rejects invalid AES keys", func(t *testing.T) {
		key := bytes.Repeat([]byte{0}, 31)
		tc, err := NewTicketCodec(key)
		assert.Error(t, err)
		assert.Nil(t, tc)
	})
}

func TestTicketCodecRoundTrip(t *testing.T) {
	tc, err := NewTicketCodec(bytes.Repeat([]byte{0xca}, 32))
	require.NoError(t, err)

	t.Run("happy case - enrollment", func(t *testing.T) {
		et := GenerateEnrollmentTicket("abcd", "aaaaaaa")

		encoded, err := tc.EncodeEnrollmentTicket(et)
		require.NoError(t, err)

		det, err := tc.DecodeEnrollmentTicket(encoded)
		require.NoError(t, err)

		assert.Equal(t, et, det)
	})

	t.Run("happy case - login", func(t *testing.T) {
		lt := GenerateLoginTicket("abcd", "https://example.com")

		encoded, err := tc.EncodeLoginTicket(lt)
		require.NoError(t, err)

		dlt, err := tc.DecodeLoginTicket(encoded)
		require.NoError(t, err)

		assert.Equal(t, lt, dlt)
	})

	t.Run("do not allow decoding one as the other", func(t *testing.T) {
		lt := GenerateLoginTicket("abcd", "https://example.com")
		et := GenerateEnrollmentTicket("abcd", "aaaaaaa")

		eet, err := tc.EncodeEnrollmentTicket(et)
		require.NoError(t, err)

		elt, err := tc.EncodeLoginTicket(lt)
		require.NoError(t, err)

		_, err = tc.DecodeLoginTicket(eet)
		require.Error(t, err)

		_, err = tc.DecodeEnrollmentTicket(elt)
		require.Error(t, err)
	})

	t.Run("be ok with bad base64", func(t *testing.T) {
		_, err := tc.DecodeLoginTicket("this-is-bad-base64!")
		require.Error(t, err)
	})

	t.Run("handle empty ticket", func(t *testing.T) {
		_, err := tc.DecodeLoginTicket("")
		require.Error(t, err)
	})

	t.Run("do not cry with small ciphertexts", func(t *testing.T) {
		encoded := base64.RawURLEncoding.EncodeToString([]byte{0x00, 0x01, 0x02, 0x03, 0x04, 0x05})

		_, err := tc.DecodeLoginTicket(encoded)
		require.Error(t, err)
	})

	t.Run("do not accept tampered tickets", func(t *testing.T) {
		lt := GenerateLoginTicket("abcd", "https://example.com/whatever")
		encoded, err := tc.EncodeLoginTicket(lt)
		require.NoError(t, err)

		raw, err := base64.RawURLEncoding.DecodeString(encoded)
		require.NoError(t, err)

		raw[len(raw)-1] ^= 0xff
		bad := base64.RawURLEncoding.EncodeToString(raw)

		_, err = tc.DecodeLoginTicket(bad)
		require.Error(t, err)
	})

	t.Run("incorrect decryption key", func(t *testing.T) {
		tc2, err := NewTicketCodec(bytes.Repeat([]byte{0}, 32))
		require.NoError(t, err)

		lt := GenerateLoginTicket("abcd", "https://example.com/whatever/two")
		encoded, err := tc.EncodeLoginTicket(lt)
		require.NoError(t, err)

		_, err = tc2.DecodeLoginTicket(encoded)
		require.Error(t, err)
	})

	t.Run("nonce is random every time", func(t *testing.T) {
		lt := GenerateLoginTicket("abcd", "https://example.com/lol/i/cant/keep/coming/up/with/these/but/it/doesnt/matter")

		encoded, err := tc.EncodeLoginTicket(lt)
		require.NoError(t, err)

		encoded2, err := tc.EncodeLoginTicket(lt)
		require.NoError(t, err)

		assert.NotEqual(t, encoded, encoded2)

		dec, err := tc.DecodeLoginTicket(encoded)
		require.NoError(t, err)

		dec2, err := tc.DecodeLoginTicket(encoded2)
		require.NoError(t, err)

		assert.Equal(t, lt, dec)
		assert.Equal(t, lt, dec2)

	})
}
