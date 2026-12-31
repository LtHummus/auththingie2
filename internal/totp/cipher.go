package totp

import (
	"encoding/base64"
	"encoding/json"
	"fmt"

	"github.com/lthummus/auththingie2/internal/encryption"
)

type TicketCodec struct {
	encryptor *encryption.Encryptor
}

func NewTicketCodec(key []byte) (*TicketCodec, error) {
	encryptor, err := encryption.NewEncryptor(key)
	if err != nil {
		return nil, err
	}

	return &TicketCodec{
		encryptor: encryptor,
	}, nil
}

func (c *TicketCodec) encode(ticket any, kind []byte) (string, error) {
	payload, err := json.Marshal(ticket)
	if err != nil {
		return "", fmt.Errorf("totp: encode: could not marshal JSON: %w", err)
	}
	sealed := c.encryptor.Encrypt(payload, kind)
	return base64.RawURLEncoding.EncodeToString(sealed), nil
}

func (c *TicketCodec) decode(input string, kind []byte, dest any) error {
	sealed, err := base64.RawURLEncoding.DecodeString(input)
	if err != nil {
		return fmt.Errorf("totp: decode: could not decode base64 ticket string: %w", err)
	}

	payload, err := c.encryptor.Decrypt(sealed, kind)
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
