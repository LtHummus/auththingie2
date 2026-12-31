package encryption

import (
	"crypto/aes"
	"crypto/cipher"
	"fmt"
)

type Encryptor struct {
	cipher cipher.AEAD
}

func NewEncryptor(key []byte) (*Encryptor, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("encryption: NewEncryptor: could not initialize AES: %w", err)
	}

	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, fmt.Errorf("encryption: NewEncryptor: could not initialize GCM: %w", err)
	}

	return &Encryptor{cipher: aead}, nil
}

func (e *Encryptor) Encrypt(plaintext []byte, aad []byte) []byte {
	return e.cipher.Seal(nil, nil, plaintext, aad) // #nosec G407 -- NewGCMWithRandomNonce generates a nonce internally
}

func (e *Encryptor) Decrypt(ciphertext []byte, aad []byte) ([]byte, error) {
	return e.cipher.Open(nil, nil, ciphertext, aad)
}
