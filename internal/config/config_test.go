package config

import (
	"strings"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/lthummus/auththingie2/internal/argon"
)

func prepareViper(t *testing.T, config string) {
	viper.SetConfigType("yaml")
	err := viper.ReadConfig(strings.NewReader(config))
	require.NoError(t, err)
	t.Cleanup(func() {
		viper.Reset()
	})
}

func TestValidateConfig(t *testing.T) {
	t.Run("everything is good", func(t *testing.T) {
		prepareViper(t, `
db:
    kind: sqlite
server:
    auth_url: https://auth.example.com
    domain: example.com
    secret_key: foo
`)

		errors := ValidateConfig()
		assert.Empty(t, errors)
	})

	t.Run("missing secret key and path", func(t *testing.T) {
		prepareViper(t, `
db:
    kind: sqlite
server:
    auth_url: https://auth.example.com
    domain: example.com
`)
		errors := ValidateConfig()
		assert.Len(t, errors, 1)

		assert.Equal(t, "one of server.secret_key or server.secret_key_path must be set", errors[0])
	})

	t.Run("no error when missing key but have path", func(t *testing.T) {
		prepareViper(t, `
db:
    kind: sqlite
server:
    auth_url: https://auth.example.com
    domain: example.com
    secret_key_path: /tmp/whatever
`)
		errors := ValidateConfig()
		assert.Len(t, errors, 0)
	})

	t.Run("no error when have key but no path", func(t *testing.T) {
		prepareViper(t, `
db:
    kind: sqlite
server:
    auth_url: https://auth.example.com
    domain: example.com
    secret_key: hello-world
`)
		errors := ValidateConfig()
		assert.Len(t, errors, 0)
	})

	t.Run("wrong db kind", func(t *testing.T) {
		prepareViper(t, `
db:
    kind: postgresql
server:
    auth_url: https://auth.example.com
    domain: example.com
    secret_key: foo
`)
		errors := ValidateConfig()
		assert.Len(t, errors, 1)

		assert.Equal(t, "invalid `db.kind`; must be `sqlite`", errors[0])
	})

	t.Run("missing auth_url", func(t *testing.T) {
		prepareViper(t, `
db:
    kind: sqlite
server:
    domain: example.com
    secret_key: foo
`)
		errors := ValidateConfig()
		assert.Len(t, errors, 1)

		assert.Equal(t, "`server.auth_url` is not set", errors[0])
	})

	t.Run("invalid auth_url", func(t *testing.T) {
		prepareViper(t, `
db:
    kind: sqlite
server:
    auth_url: :aaa
    domain: example.com
    secret_key: foo
`)
		errors := ValidateConfig()
		assert.Len(t, errors, 1)

		assert.Equal(t, "`server.auth_url` is not a valid URL", errors[0])
	})

	t.Run("missing domain", func(t *testing.T) {
		prepareViper(t, `
db:
    kind: sqlite
server:
    auth_url: https://auth.example.com
    secret_key: foo
`)
		errors := ValidateConfig()
		assert.Len(t, errors, 1)

		assert.Equal(t, "server.domain is not set", errors[0])
	})

	t.Run("multiple things wrong", func(t *testing.T) {
		prepareViper(t, `
db:
    kind: mysql
server:
    auth_url: :bad
    secret_key: foo
`)
		errors := ValidateConfig()
		assert.Len(t, errors, 3)
	})
}

func TestIsDocker(t *testing.T) {
	t.Run("env var is unset", func(t *testing.T) {
		assert.False(t, IsDocker())
	})

	t.Run("env var is set", func(t *testing.T) {
		t.Setenv("AT2_MODE", "docker")
		assert.True(t, IsDocker())
	})
}

func TestIsProductionMode(t *testing.T) {
	t.Run("env var is unset", func(t *testing.T) {
		assert.False(t, IsProductionMode())
	})

	t.Run("env var is set to something non-prod", func(t *testing.T) {
		t.Setenv("ENVIRONMENT", "test")
		assert.False(t, IsProductionMode())
	})

	t.Run("env var indicates prod mode", func(t *testing.T) {
		t.Setenv("ENVIRONMENT", "prod")
		assert.True(t, IsProductionMode())
	})
}

func TestIsDebugLoggingEnabled(t *testing.T) {
	t.Run("env var is unset", func(t *testing.T) {
		assert.False(t, IsDebugLoggingEnabled())
	})

	t.Run("env var is set to something else", func(t *testing.T) {
		t.Setenv("DEBUG_LOG", "false")
		assert.False(t, IsDebugLoggingEnabled())
	})

	t.Run("env var says yes", func(t *testing.T) {
		t.Setenv("DEBUG_LOG", "true")
		assert.True(t, IsDebugLoggingEnabled())
	})
}

func TestEnableDebugPage(t *testing.T) {
	t.Cleanup(func() {
		DebugFlagOverride.Store(0)
	})

	t.Run("defaults for prod mode", func(t *testing.T) {
		t.Setenv("ENVIRONMENT", "prod")
		assert.False(t, EnableDebugPage())
	})

	t.Run("defaults for non-prod", func(t *testing.T) {
		assert.True(t, EnableDebugPage())
	})

	t.Run("explicitly enable in prod", func(t *testing.T) {
		t.Setenv("ENVIRONMENT", "prod")
		t.Setenv("ENABLE_DEBUG_PAGE", "true")
		assert.True(t, EnableDebugPage())
	})

	t.Run("prod mode and flag is set", func(t *testing.T) {
		t.Setenv("ENVIRONMENT", "prod")
		DebugFlagOverride.Store(1)
		assert.True(t, EnableDebugPage())
	})

}

func TestCleanupDefaultArgon(t *testing.T) {
	t.Run("complete cleanup", func(t *testing.T) {
		t.Cleanup(func() {
			viper.Reset()
		})

		viper.SetDefault(argon.MemoryKey, argon.DefaultMemory)
		viper.SetDefault(argon.IterationKey, argon.DefaultIterations)
		viper.SetDefault(argon.ParallelismKey, argon.DefaultParallelism)
		viper.SetDefault(argon.SaltLengthKey, argon.DefaultSaltLength)
		viper.SetDefault(argon.KeyLengthKey, argon.DefaultKeyLength)

		everything := viper.AllSettings()

		cleanDefaultArgon(everything)

		assert.Len(t, everything, 0)
	})

	t.Run("leave only non-default keys", func(t *testing.T) {
		t.Cleanup(func() {
			viper.Reset()
		})

		viper.SetDefault(argon.MemoryKey, argon.DefaultMemory)
		viper.SetDefault(argon.IterationKey, argon.DefaultIterations)
		viper.SetDefault(argon.ParallelismKey, 56)
		viper.SetDefault(argon.SaltLengthKey, argon.DefaultSaltLength)
		viper.SetDefault(argon.KeyLengthKey, 952348)

		everything := viper.AllSettings()

		cleanDefaultArgon(everything)

		assert.Len(t, everything, 1)

		securityBlock := everything["security"].(map[string]any)
		assert.Len(t, securityBlock, 1)

		argonBlock := securityBlock["argon2"].(map[string]any)
		assert.Len(t, argonBlock, 2)

		assert.Equal(t, 952348, argonBlock["keylength"])
		assert.Equal(t, 56, argonBlock["parallelism"])
	})

	t.Run("leave other security things alone", func(t *testing.T) {
		t.Cleanup(func() {
			viper.Reset()
		})

		viper.SetDefault(argon.MemoryKey, argon.DefaultMemory)
		viper.SetDefault(argon.IterationKey, argon.DefaultIterations)
		viper.SetDefault(argon.ParallelismKey, argon.DefaultParallelism)
		viper.SetDefault(argon.SaltLengthKey, argon.DefaultSaltLength)
		viper.SetDefault(argon.KeyLengthKey, argon.DefaultKeyLength)

		viper.Set("security.foo", "hello")

		everything := viper.AllSettings()

		cleanDefaultArgon(everything)

		assert.Len(t, everything, 1)
	})
}

func TestValidateAuthURL(t *testing.T) {
	tests := []struct {
		URL           string
		ExpectedError *string
	}{
		{URL: "https://auth.example.com", ExpectedError: nil},
		{URL: "https://example.com", ExpectedError: nil},
		{URL: "ftp://example.com", ExpectedError: new("invalid scheme: must be http or https")},
		{URL: "https:///foo", ExpectedError: new("invalid host: can not be empty")},
		{URL: "https://hello:world@auth.example.com", ExpectedError: new("invalid url: can not have credentials (username:password) in URL")},
		{URL: "https://auth.example.com/?foo=bar", ExpectedError: new("invalid url: can not have query string")},
		{URL: "https://auth.example.com/#hello", ExpectedError: new("invalid url: can not have a URL fragment in it")},
		{URL: "https://auth.example.com/hi", ExpectedError: new("invalid url: can not contain path")},
		{URL: "https://auth.example.com/", ExpectedError: new("invalid url: can not have trailing slash")},
	}

	for _, curr := range tests {
		t.Run(curr.URL, func(t *testing.T) {
			if curr.ExpectedError == nil {
				assert.NoError(t, ValidateAuthURL(curr.URL))
			} else {
				err := ValidateAuthURL(curr.URL)
				require.Error(t, err)
				assert.Equal(t, *curr.ExpectedError, err.Error())
			}
		})
	}
}
