package keys

import (
	"crypto/hkdf"
	"crypto/sha256"
	"fmt"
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

func Derive(key []byte) (Keys, error) {
	var ret Keys
	if len(key) == 0 {
		return ret, fmt.Errorf("keys: Derive: empty secret")
	}

	var err error
	ret.CookieEncryption, err = hkdf.Key(sha256.New, key, nil, CookieEncryption, KeySize)
	if err != nil {
		return Keys{}, fmt.Errorf("keys: Derive: could not derive cookie encryption key: %w", err)
	}

	ret.CookieSigning, err = hkdf.Key(sha256.New, key, nil, CookieSigning, KeySize)
	if err != nil {
		return Keys{}, fmt.Errorf("keys: Derive: could not derive cookie signing key: %w", err)
	}

	ret.TOTPEncryption, err = hkdf.Key(sha256.New, key, nil, TOTPEncryption, KeySize)
	if err != nil {
		return Keys{}, fmt.Errorf("keys: Derive: could not derive TOTP encryption key: %w", err)
	}

	// TODO: do we want to clear the key from parameters in here? downsides: that makes this not a pure
	//       function anymore, which kind of sucks, but oh well. upsides: we don't have to rely on the caller
	//       to wipe the key from memory

	return ret, nil
}
