package totp

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/json"
	"fmt"
)

type TicketCodec struct {
	cipher cipher.AEAD
}

func NewTicketCodec(key []byte) (*TicketCodec, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("totp: NewTicketCodec: could not initialize AES: %w", err)
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, fmt.Errorf("totp: NewTicketCodec: could not initialize GCM: %w", err)
	}

	return &TicketCodec{
		cipher: aead,
	}, nil
}

func (c *TicketCodec) encode(ticket any, kind []byte) (string, error) {
	payload, err := json.Marshal(ticket)
	if err != nil {
		return "", fmt.Errorf("totp: encode: could not marshal JSON: %w", err)
	}
	sealed := c.cipher.Seal(nil, nil, payload, kind) // #nosec G407 -- NewGCMWithRandomNonce generates a nonce internally
	return base64.RawURLEncoding.EncodeToString(sealed), nil
}

func (c *TicketCodec) decode(input string, kind []byte, dest any) error {
	sealed, err := base64.RawURLEncoding.DecodeString(input)
	if err != nil {
		return fmt.Errorf("totp: decode: could not decode base64 ticket string: %w", err)
	}

	payload, err := c.cipher.Open(nil, nil, sealed, kind)
	if err != nil {
		return fmt.Errorf("totp: decode: could not decrypt ticket: %w", err)
	}
	err = json.Unmarshal(payload, dest)
	if err != nil {
		return fmt.Errorf("totp: decode: could not unmarshal ticket: %w", err)
	}
	return nil
}

func (c *TicketCodec) EncodeLoginTicket(t LoginTicket) (string, error) {
	return c.encode(t, loginKind)
}

func (c *TicketCodec) DecodeLoginTicket(encoded string) (LoginTicket, error) {
	var t LoginTicket
	err := c.decode(encoded, loginKind, &t)
	return t, err
}

func (c *TicketCodec) EncodeEnrollmentTicket(t EnrollmentTicket) (string, error) {
	return c.encode(t, enrollmentKind)
}

func (c *TicketCodec) DecodeEnrollmentTicket(encoded string) (EnrollmentTicket, error) {
	var t EnrollmentTicket
	err := c.decode(encoded, enrollmentKind, &t)
	return t, err
}
