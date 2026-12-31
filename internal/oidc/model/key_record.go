package model

import (
	"time"

	"github.com/lthummus/auththingie2/internal/encryption"
)

var encryptionAAD = []byte("oidc-signing-key")

type KeyRecord struct {
	ID                       string
	Algorithm                string
	PrivateKeyBytes          []byte
	DecryptedPrivateKeyBytes []byte
	PublicKeyBytes           []byte
	CreatedAt                time.Time
	RetiredAt                *time.Time
	ExpiresAt                *time.Time
}

func (kr *KeyRecord) EncryptPrivateKey(encryptor *encryption.Encryptor) {
	kr.PrivateKeyBytes = encryptor.Encrypt(kr.DecryptedPrivateKeyBytes, encryptionAAD)
}

func (kr *KeyRecord) DecryptPrivateKey(encryptor *encryption.Encryptor) error {
	decrypted, err := encryptor.Decrypt(kr.PrivateKeyBytes, encryptionAAD)
	if err != nil {
		return err
	}
	kr.DecryptedPrivateKeyBytes = decrypted
	return nil
}

func (kr *KeyRecord) ClearPrivateKey() {
	clear(kr.DecryptedPrivateKeyBytes)
}
