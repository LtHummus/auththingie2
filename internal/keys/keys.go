package keys

import (
	"crypto/hkdf"
	"crypto/pbkdf2"
	"crypto/sha256"
	"fmt"
	"os"
	"strings"

	"github.com/rs/zerolog/log"
	"github.com/spf13/viper"

	"github.com/lthummus/auththingie2/internal/config"
)

const (
	CookieEncryption = "at2/cookie/encryption/v1"
	CookieSigning    = "at2/cookie/signing/v1"
	TOTPEncryption   = "at2/totp/encryption/v1"

	KeySize = 32
)

type Keys struct {
	CookieEncryption []byte
	CookieSigning    []byte
	TOTPEncryption   []byte
}

func getRootSecret(v *viper.Viper) (string, error) {
	if secretKeyPath := v.GetString(config.ConfigKeyServerSecretKeyPath); secretKeyPath != "" {
		secretBytes, err := os.ReadFile(secretKeyPath)
		if err != nil {
			return "", fmt.Errorf("keys: getRootSecret: could not read secret file: %w", err)
		}

		secretString := strings.TrimSpace(string(secretBytes))
		if len(secretString) == 0 {
			log.Error().Str("secret_key_path", secretKeyPath).Msg("key file does not contain valid server secret")
			return "", fmt.Errorf("keys: getRootSecret: secret can not be empty")
		}

		log.Info().Str("secret_key_path", secretKeyPath).Msg("loading root secret")
		return secretString, nil
	} else if secret := v.GetString(config.ConfigKeyServerSecretKey); secret != "" {
		log.Info().Msg("loading root secret from config file")
		return secret, nil
	}

	return "", fmt.Errorf("keys: getRootSecret: no secret or key file specified in configuration")
}

func Derive(v *viper.Viper, salt []byte, iterations int) (Keys, error) {
	var ret Keys

	serverSecret, err := getRootSecret(v)
	if err != nil {
		return ret, err
	}

	rootKey, err := pbkdf2.Key(sha256.New, serverSecret, salt, iterations, KeySize)
	if err != nil {
		return ret, fmt.Errorf("keys: Derive: could not derive root key: %w", err)
	}

	ret.CookieEncryption, err = hkdf.Key(sha256.New, rootKey, nil, CookieEncryption, KeySize)
	if err != nil {
		return Keys{}, fmt.Errorf("keys: Derive: could not derive cookie encryption key: %w", err)
	}

	ret.CookieSigning, err = hkdf.Key(sha256.New, rootKey, nil, CookieSigning, KeySize)
	if err != nil {
		return Keys{}, fmt.Errorf("keys: Derive: could not derive cookie signing key: %w", err)
	}

	ret.TOTPEncryption, err = hkdf.Key(sha256.New, rootKey, nil, TOTPEncryption, KeySize)
	if err != nil {
		return Keys{}, fmt.Errorf("keys: Derive: could not derive TOTP encryption key: %w", err)
	}

	for i := range rootKey {
		rootKey[i] = 0
	}

	return ret, nil
}
