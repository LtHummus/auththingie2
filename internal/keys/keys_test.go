package keys

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testCookieEncryption = "cf784a562da9646988e02548452b36306610850a59fd22132853cce33e3452c0"
	testCookieSigning    = "85ec38147294937f8597339bf51318f7653e45e71be557a9f3c12f7fdd4e8cf7"
	testTOTPEncryption   = "053d48e620b1eb2f4c7f67e7949d15f3b8f1191634bb90daf0fdf41568ac706a"
)

func TestDerive(t *testing.T) {
	k := bytes.Repeat([]byte{167}, 32)

	derived, err := Derive(k)
	require.NoError(t, err)

	assert.Equal(t, testCookieEncryption, hex.EncodeToString(derived.CookieEncryption))
	assert.Equal(t, testCookieSigning, hex.EncodeToString(derived.CookieSigning))
	assert.Equal(t, testTOTPEncryption, hex.EncodeToString(derived.TOTPEncryption))
}
