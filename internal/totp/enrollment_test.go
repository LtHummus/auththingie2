package totp

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEnrollmentTicket_Encode(t *testing.T) {
	tc, err := NewTicketCodec(bytes.Repeat([]byte{3}, 32))
	require.NoError(t, err)

	t.Run("simple case", func(t *testing.T) {
		et := GenerateEnrollmentTicket("sampleuserID", "sampleseed")
		encoded, err := tc.EncodeEnrollmentTicket(et)
		assert.NoError(t, err)

		et2, err := tc.DecodeEnrollmentTicket(encoded)
		assert.NoError(t, err)
		assert.Equal(t, "sampleuserID", et2.UserID)
		assert.Equal(t, "sampleseed", et2.Seed)
	})
}

func TestDecodeEnrollmentTicket(t *testing.T) {
	tc, err := NewTicketCodec(bytes.Repeat([]byte{3}, 32))
	require.NoError(t, err)

	t.Run("error when decoding non-enrollment ticket", func(t *testing.T) {
		lt := GenerateLoginTicket("sample", "https://example.com")
		encoded, err := tc.EncodeLoginTicket(lt)
		require.NoError(t, err)

		_, err = tc.DecodeEnrollmentTicket(encoded)
		assert.Error(t, err)
	})
}
