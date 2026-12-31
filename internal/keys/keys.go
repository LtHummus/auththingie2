package keys

import (
	"crypto/hkdf"
	"crypto/pbkdf2"
	"crypto/sha256"
	"fmt"
	"math"
	"os"
	"strings"

	"github.com/rs/zerolog/log"
	"github.com/spf13/viper"

	"github.com/lthummus/auththingie2/internal/config"
)

const (
	CookieEncryption         = "at2/cookie/encryption/v1"
	CookieSigning            = "at2/cookie/signing/v1"
	TOTPEncryption           = "at2/totp/encryption/v1"
	OIDCSigningKeyEncryption = "at2/oidc/signing-key/encryption/v1"
	OIDCTokenKeyEncryption   = "at2/oidc/token-key/encryption/v1"

	KeySize = 32

	MinimumSatisfactoryBitsPerRuneForSecretKey float64 = 3.8
)

type Keys struct {
	CookieEncryption         []byte
	CookieSigning            []byte
	TOTPEncryption           []byte
	OIDCSigningKeyEncryption []byte
	OIDCTokenEncryptionKey   []byte
}

func calcEntropy(x string) float64 {
	if len(x) == 0 {
		return 0
	}

	runeFrequencies := make(map[rune]int)
	for _, c := range x {
		runeFrequencies[c]++
	}

	length := float64(len([]rune(x)))
	var entropy float64
	for _, qty := range runeFrequencies {
		p := float64(qty) / length
		entropy -= p * math.Log2(p)
	}

	return entropy
}

func CheckSecretKeyEntropy(secret string) error {
	bitsPerCharEntropy := calcEntropy(secret)
	if bitsPerCharEntropy < MinimumSatisfactoryBitsPerRuneForSecretKey {
		return fmt.Errorf("keys: CheckSecretKeyEntropy: secret key is not complex enough. please add more spice to your key")
	}

	return nil
}

func getRootSecret(v *viper.Viper) (string, error) {
	if secretKeyPath := v.GetString(config.ConfigKeyServerSecretKeyPath); secretKeyPath != "" {
		secretBytes, err := os.ReadFile(secretKeyPath) // #nosec G304 -- specified by server owner and used to read secrets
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
		secret = strings.TrimSpace(secret)
		if len(secret) == 0 {
			log.Error().Msg("secret_key in config file is empty")
			return "", fmt.Errorf("keys: getRootSecret: secret can not be empty")
		}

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

	err = CheckSecretKeyEntropy(serverSecret)
	if err != nil {
		log.Warn().Err(err).Msg("please use a more secure secret key. Add more letters, numbers, and symbols")
	}

	if len(salt) < 16 {
		log.Warn().Msg("salt (from database) should be at least 16 bytes")
	}

	if iterations < 600000 {
		log.Warn().Msg("iteration count (from database) should be at least 600000")
	}

	rootKey, err := pbkdf2.Key(sha256.New, serverSecret, salt, iterations, KeySize)
	if err != nil {
		return ret, fmt.Errorf("keys: Derive: could not derive root key: %w", err)
	}
	defer clear(rootKey)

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

	ret.OIDCSigningKeyEncryption, err = hkdf.Key(sha256.New, rootKey, nil, OIDCSigningKeyEncryption, KeySize)
	if err != nil {
		return Keys{}, fmt.Errorf("keys: Derive: could not derive OIDC Signing Key Encryption Key: %w", err)
	}

	ret.OIDCTokenEncryptionKey, err = hkdf.Key(sha256.New, rootKey, nil, OIDCTokenKeyEncryption, KeySize)
	if err != nil {
		return Keys{}, fmt.Errorf("keys: Derive: could not derive OIDC Token Encryption Key: %w", err)
	}

	return ret, nil
}
