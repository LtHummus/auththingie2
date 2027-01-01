package model

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strings"
	"time"
)

// TODO: this is croker base32 which is also used by the FTUE code, so maybe DRY this out at some point?
var codeEncoder = base32.NewEncoding("0123456789ABCDEFGHJKMNPQRSTVWXYZ").WithPadding(base32.NoPadding)

var ErrInvalidClientSecret = errors.New("invalid client secret")

const (
	secretEntropyBits = 160
	secretBytes       = secretEntropyBits / 8
)

type ClientSummary struct {
	ID   string
	Name string
}

type Client struct {
	ID               string
	Name             string
	SecretHash       string
	SecretTimestamp  time.Time
	Enabled          bool
	AllowAllUsers    bool
	AllowedRedirects []string
	AllowedRoles     []string
	ExposedRoles     []string
	Scopes           []string
	CreatedAt        time.Time
	UpdatedAt        time.Time
}

func (c *Client) UserAllowed(roles []string) bool {
	if c.AllowAllUsers {
		return true
	}

	for _, curr := range roles {
		if slices.Contains(c.AllowedRoles, curr) {
			return true
		}
	}

	return false
}

func ValidateURI(rawURI string) error {
	u, err := url.Parse(rawURI)
	if err != nil {
		return fmt.Errorf("invalid redirect URI: %w", err)
	}

	if !u.IsAbs() || u.Hostname() == "" {
		return errors.New("redirect URI must be an absolute URL with a hostname")
	}

	if u.Scheme != "https" {
		return errors.New("redirect URI must use HTTPS")
	}

	if u.User != nil {
		return errors.New("redirect URI must not contain user info")
	}

	if u.Fragment != "" {
		return errors.New("redirect URI can not contain a fragment")
	}

	if strings.Contains(u.Hostname(), "*") {
		return errors.New("redirect URI can not be a wildcarded domain")
	}

	if strings.ContainsAny(rawURI, "\n\t\r\\") {
		return errors.New("redirect URI contains invalid characters")
	}

	return nil
}

func NewOIDCClient(name string, redirectURI string) (*Client, string, error) {
	err := ValidateURI(redirectURI)
	if err != nil {
		return nil, "", err
	}

	c := &Client{
		Name:             name,
		Enabled:          true,
		AllowedRedirects: []string{redirectURI},
	}

	secret, err := c.GenerateSecret()
	if err != nil {
		return nil, "", err
	}

	return c, secret, nil
}

func (c *Client) GenerateSecret() (string, error) {
	b := make([]byte, secretBytes)
	_, err := io.ReadFull(rand.Reader, b)
	if err != nil {
		return "", err
	}

	// every fiber in my being hates this, but apparently NIST is cool with this (NIST SP 800-63B 5.1.2.2) and they
	// know better than I do (note this only applies because we're using 160 bits of entropy, NIST requires 112 bits of
	// entropy for this)
	secret := codeEncoder.EncodeToString(b)
	hashed := sha256.Sum256([]byte(secret))

	c.SecretHash = hex.EncodeToString(hashed[:])
	c.SecretTimestamp = time.Now()

	return secret, nil
}

func (c *Client) ValidateSecret(guess string) error {
	wanted, err := hex.DecodeString(c.SecretHash)
	if err != nil || len(wanted) != sha256.Size {
		return ErrInvalidClientSecret
	}
	got := sha256.Sum256([]byte(guess))

	if subtle.ConstantTimeCompare(got[:], wanted) == 0 {
		return ErrInvalidClientSecret
	}

	return nil
}
