package keys

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/lthummus/auththingie2/internal/config"
)

const (
	testCookieEncryption = "57e8e80315a51f2d47fe4c44ed756e72100153f2466ab7db650158741bee2210"
	testCookieSigning    = "a887e364457694dadf7a773ca49b21596efbd60d01c767d319bf97270c17b52e"
	testTOTPEncryption   = "3c94302b7405459db94e092fa35d3c4e2c2153fd0b25787f323020f0fab8698a"
)

func TestDerive(t *testing.T) {
	salt := bytes.Repeat([]byte{167}, 32)

	v := viper.New()
	v.Set(config.ConfigKeyServerSecretKey, "aaaaaa")

	derived, err := Derive(v, salt, 600000)
	require.NoError(t, err)

	assert.Equal(t, testCookieEncryption, hex.EncodeToString(derived.CookieEncryption))
	assert.Equal(t, testCookieSigning, hex.EncodeToString(derived.CookieSigning))
	assert.Equal(t, testTOTPEncryption, hex.EncodeToString(derived.TOTPEncryption))
}

func Test_calcEntropy(t *testing.T) {
	tests := []struct {
		Input          string
		ExpectedOutput float64
	}{
		{
			Input:          "aaaaaaa",
			ExpectedOutput: 0,
		},
		{
			Input:          "1223334444",
			ExpectedOutput: 1.84644,
		},
		{
			Input:          "aaaabbbb",
			ExpectedOutput: 1.0,
		},
		{
			Input:          "aaaabbbbcccc",
			ExpectedOutput: 1.584963,
		},
		{
			Input:          "rT651=eUEc#t4$W",
			ExpectedOutput: 3.906891,
		},
		{
			Input:          "707638077379781",
			ExpectedOutput: 2.472906,
		},
		{
			Input:          "56swe4jCV4tEf7I",
			ExpectedOutput: 3.773557,
		},
	}

	for _, curr := range tests {
		t.Run(curr.Input, func(t *testing.T) {
			assert.InDelta(t, curr.ExpectedOutput, calcEntropy(curr.Input), 0.0001)
		})
	}
}

func TestGetRootSecret(t *testing.T) {
	t.Run("explicitly specified in config", func(t *testing.T) {
		v := viper.New()
		v.Set(config.ConfigKeyServerSecretKey, "my-test-secret")

		s, err := getRootSecret(v)
		require.NoError(t, err)

		assert.Equal(t, "my-test-secret", s)
	})

	t.Run("reject all whitespace in explicit secret", func(t *testing.T) {
		v := viper.New()
		v.Set(config.ConfigKeyServerSecretKey, "    ")

		_, err := getRootSecret(v)
		require.Error(t, err)
	})

	t.Run("nothing specified", func(t *testing.T) {
		v := viper.New()

		s, err := getRootSecret(v)
		assert.Empty(t, s)
		assert.Error(t, err)
	})

	t.Run("simple file", func(t *testing.T) {
		tempFilename := filepath.Join(t.TempDir(), "secure-secret")
		if err := os.WriteFile(tempFilename, []byte("some-secret"), 0600); err != nil {
			t.Fatal(err)
		}

		v := viper.New()
		v.Set(config.ConfigKeyServerSecretKeyPath, tempFilename)

		s, err := getRootSecret(v)
		require.NoError(t, err)
		assert.Equal(t, "some-secret", s)
	})

	t.Run("strip ending newline", func(t *testing.T) {
		tempFilename := filepath.Join(t.TempDir(), "secure-secret")
		if err := os.WriteFile(tempFilename, []byte("another-secret\n"), 0600); err != nil {
			t.Fatal(err)
		}

		v := viper.New()
		v.Set(config.ConfigKeyServerSecretKeyPath, tempFilename)

		s, err := getRootSecret(v)
		require.NoError(t, err)
		assert.Equal(t, "another-secret", s)
	})

	t.Run("file takes precedence", func(t *testing.T) {
		tempFilename := filepath.Join(t.TempDir(), "secure-secret")
		if err := os.WriteFile(tempFilename, []byte("i-want-this-secret"), 0600); err != nil {
			t.Fatal(err)
		}

		v := viper.New()
		v.Set(config.ConfigKeyServerSecretKeyPath, tempFilename)
		v.Set(config.ConfigKeyServerSecretKey, "not-this-one")

		s, err := getRootSecret(v)
		require.NoError(t, err)
		assert.Equal(t, "i-want-this-secret", s)
	})

	t.Run("all whitespace in file", func(t *testing.T) {
		tempFilename := filepath.Join(t.TempDir(), "secure-secret")
		if err := os.WriteFile(tempFilename, []byte("   \t   \n"), 0600); err != nil {
			t.Fatal(err)
		}

		v := viper.New()
		v.Set(config.ConfigKeyServerSecretKeyPath, tempFilename)

		s, err := getRootSecret(v)
		require.Error(t, err)
		assert.Empty(t, s)
	})

	t.Run("secret file does not exist", func(t *testing.T) {
		v := viper.New()
		v.Set(config.ConfigKeyServerSecretKeyPath, "/tmp/this/file/does/not/exist")

		s, err := getRootSecret(v)
		require.Error(t, err)
		assert.Empty(t, s)
	})
}
