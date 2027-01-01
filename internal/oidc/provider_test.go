package oidc

import (
	"bytes"
	"crypto/rsa"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/zitadel/oidc/v3/pkg/oidc"

	"github.com/lthummus/auththingie2/internal/encryption"
	"github.com/lthummus/auththingie2/internal/oidc/model"
)

func generateTestKeyRecord(t *testing.T, encryptor *encryption.Encryptor, createdAt time.Time, retiredAt *time.Time, expiresAt *time.Time) (SigningKey, model.KeyRecord) {
	t.Helper()

	sk := generateTestKey(t)
	sk.createdAt = createdAt
	sk.retiredAt = retiredAt
	sk.expiresAt = expiresAt

	kr, err := sk.ToKeyRecord(encryptor)
	require.NoError(t, err)

	return *sk, *kr

}

func TestProvider_sortSigningKeys(t *testing.T) {
	enc, encErr := encryption.NewEncryptor(bytes.Repeat([]byte{0xf0}, 32))
	require.NoError(t, encErr)

	t.Run("happy case", func(t *testing.T) {
		ak, akr := generateTestKeyRecord(t, enc, time.Now().Add(-24*time.Hour), nil, nil)
		k1, k1r := generateTestKeyRecord(t, enc, time.Now().Add(-72*time.Hour), new(time.Now().Add(-48*time.Hour)), new(time.Now().Add(24*time.Hour)))
		k2, k2r := generateTestKeyRecord(t, enc, time.Now().Add(-48*time.Hour), new(time.Now().Add(-24*time.Hour)), new(time.Now().Add(1*time.Hour)))

		p := &Provider{
			encryptor: enc,
		}
		err := p.sortSigningKeys([]model.KeyRecord{akr, k1r, k2r})
		require.NoError(t, err)

		require.Len(t, p.otherKeys, 2)

		assert.Equal(t, ak.privateKey, p.activeKey.privateKey)
		assert.ElementsMatch(t, []*rsa.PublicKey{k1.publicKey, k2.publicKey}, []*rsa.PublicKey{p.otherKeys[0].publicKey, p.otherKeys[1].publicKey})
	})

	t.Run("active key does not have a private key", func(t *testing.T) {
		_, akr := generateTestKeyRecord(t, enc, time.Now().Add(72*time.Hour), nil, nil)
		akr.PrivateKeyBytes = []byte{}

		p := &Provider{encryptor: enc}
		err := p.sortSigningKeys([]model.KeyRecord{akr})
		require.Error(t, err)
		assert.ErrorContains(t, err, "active key has no private key")
	})

	t.Run("no active key", func(t *testing.T) {
		_, k1r := generateTestKeyRecord(t, enc, time.Now().Add(-72*time.Hour), new(time.Now().Add(-48*time.Hour)), new(time.Now().Add(24*time.Hour)))
		_, k2r := generateTestKeyRecord(t, enc, time.Now().Add(-48*time.Hour), new(time.Now().Add(-24*time.Hour)), new(time.Now().Add(1*time.Hour)))

		p := &Provider{encryptor: enc}
		err := p.sortSigningKeys([]model.KeyRecord{k1r, k2r})
		require.Error(t, err)
		assert.ErrorContains(t, err, "there is no active key set")
	})

	t.Run("multiple active keys", func(t *testing.T) {
		_, ak1 := generateTestKeyRecord(t, enc, time.Now().Add(-72*time.Hour), nil, nil)
		_, ak2 := generateTestKeyRecord(t, enc, time.Now().Add(-48*time.Hour), nil, nil)

		p := &Provider{encryptor: enc}
		err := p.sortSigningKeys([]model.KeyRecord{ak1, ak2})
		require.Error(t, err)
		assert.ErrorContains(t, err, "there's more than one active key")
	})
}

func TestProvider_DenyAuthRequest(t *testing.T) {
	p := &Provider{
		issuer:       "https://auth.example.com",
		authRequests: newAuthRequestStore(),
	}

	zp, err := newZitadelProvider(p, p.issuer, [32]byte{}, "test-key")
	require.NoError(t, err)
	p.zitadelProvider = zp

	req, err := p.CreateAuthRequest(t.Context(), &oidc.AuthRequest{
		ClientID:     "sample-client",
		RedirectURI:  "https://app.example.com/callback",
		ResponseType: oidc.ResponseTypeCode,
		State:        "some-random-state",
	}, "")
	require.NoError(t, err)

	r := httptest.NewRequest(http.MethodGet, "/oidc/login", nil)
	w := httptest.NewRecorder()

	p.DenyAuthRequest(w, r, req)

	resp := w.Result()
	require.Equal(t, http.StatusFound, resp.StatusCode)

	redirectTo, err := resp.Location()
	require.NoError(t, err)

	assert.Equal(t, "https", redirectTo.Scheme)
	assert.Equal(t, "app.example.com", redirectTo.Host)
	assert.Equal(t, "/callback", redirectTo.Path)

	q := redirectTo.Query()
	assert.Equal(t, "access_denied", q.Get("error"))
	assert.NotEmpty(t, q.Get("error_description"))
	assert.Equal(t, "some-random-state", q.Get("state"))
	assert.False(t, q.Has("code"))

	_, err = p.AuthRequestByID(t.Context(), req.GetID())
	assert.ErrorIs(t, err, errAuthRequestNotFound)
}
