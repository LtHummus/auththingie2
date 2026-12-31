package oidcprovider

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"math/big"
	"time"

	"github.com/lthummus/auththingie2/internal/encryption"
	"github.com/lthummus/auththingie2/internal/oidc"
)

const (
	KeyTypeRSA     = "RSA"
	AlgorithmRS256 = "RS256"
)

type SigningKey struct {
	id         string
	algorithm  string
	privateKey *rsa.PrivateKey
	publicKey  *rsa.PublicKey
	createdAt  time.Time
	retiredAt  *time.Time
	expiresAt  *time.Time
}

func keyID(pub *rsa.PublicKey) string {
	e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes())
	n := base64.RawURLEncoding.EncodeToString(pub.N.Bytes())

	canonical := fmt.Sprintf(`{"e":"%s","kty":"RSA","n":"%s"}`, e, n)
	hash := sha256.Sum256([]byte(canonical))
	return base64.RawURLEncoding.EncodeToString(hash[:])
}

func NewSigningKey(size int) (*SigningKey, error) {
	priv, err := rsa.GenerateKey(rand.Reader, size)
	if err != nil {
		return nil, err
	}

	pub := priv.PublicKey

	return &SigningKey{
		id:         keyID(&pub),
		privateKey: priv,
		publicKey:  &pub,
		algorithm:  KeyTypeRSA,
		createdAt:  time.Now(),
	}, nil
}

func FromKeyRecord(record *oidc.KeyRecord, encryptor *encryption.Encryptor) (*SigningKey, error) {
	sk := &SigningKey{
		id:        record.ID,
		algorithm: record.Algorithm,
		createdAt: record.CreatedAt,
		retiredAt: record.RetiredAt,
		expiresAt: record.ExpiresAt,
	}
	defer record.ClearPrivateKey()

	if record.Algorithm != KeyTypeRSA {
		return nil, fmt.Errorf("oidcprovider: FromKeyRecord: only rsa keys are supported, got %s", record.Algorithm)
	}

	parsedPublicKey, err := x509.ParsePKIXPublicKey(record.PublicKeyBytes)
	if err != nil {
		return nil, err
	}
	publicKey, ok := parsedPublicKey.(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("oidcprovider: FromKeyRecord: public key is not an RSA public key, it's a %T", parsedPublicKey)
	}

	sk.publicKey = publicKey

	if len(record.PrivateKeyBytes) == 0 {
		// key has been expired and we no longer have the private key anymore, but we keep the public portion around
		// for signature validation
		return sk, nil
	}

	err = record.DecryptPrivateKey(encryptor)
	if err != nil {
		return nil, err
	}

	parsedPrivateKey, err := x509.ParsePKCS8PrivateKey(record.DecryptedPrivateKeyBytes)
	if err != nil {
		return nil, err
	}

	privateKey, ok := parsedPrivateKey.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("oidc: FromKeyRecord: key is not an RSA private key, it's %T", parsedPrivateKey)
	}
	sk.privateKey = privateKey

	if !publicKey.Equal(&privateKey.PublicKey) {
		return nil, fmt.Errorf("oidc: FromKeyRecord: public key does not match given private key")
	}

	return sk, nil

}

func (sk *SigningKey) ToKeyRecord(encryptor *encryption.Encryptor) (*oidc.KeyRecord, error) {
	kr := &oidc.KeyRecord{
		ID:                       sk.id,
		Algorithm:                sk.algorithm,
		PrivateKeyBytes:          nil,
		DecryptedPrivateKeyBytes: nil,
		PublicKeyBytes:           nil,
		CreatedAt:                sk.createdAt,
		RetiredAt:                sk.retiredAt,
		ExpiresAt:                sk.expiresAt,
	}

	privateKeyDER, err := x509.MarshalPKCS8PrivateKey(sk.privateKey)
	if err != nil {
		return nil, err
	}
	defer clear(privateKeyDER)

	publicKeyDER, err := x509.MarshalPKIXPublicKey(sk.publicKey)
	if err != nil {
		return nil, err
	}

	kr.PublicKeyBytes = publicKeyDER
	kr.DecryptedPrivateKeyBytes = privateKeyDER
	kr.EncryptPrivateKey(encryptor)

	return kr, nil
}
