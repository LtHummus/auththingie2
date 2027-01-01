package oidc

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/lthummus/auththingie2/internal/mocks"
	"github.com/lthummus/auththingie2/internal/oidc/model"
)

func TestProvider_GetClientByClientID(t *testing.T) {
	t.Run("happy case", func(t *testing.T) {
		mockDB := mocks.NewMockDB(t)
		p := &Provider{storage: mockDB, idTokenLifetime: 12 * time.Minute}

		record := &model.Client{ID: "app", Enabled: true, AllowedRedirects: []string{"https://app.example.com/callback"}, Scopes: []string{"roles"}}
		mockDB.On("GetOIDCClientByID", t.Context(), "app").Return(record, nil)
		c, err := p.GetClientByClientID(t.Context(), "app")
		require.NoError(t, err)
		assert.Equal(t, record.ID, c.GetID())
		assert.Equal(t, record.AllowedRedirects, c.RedirectURIs())
		assert.Equal(t, p.idTokenLifetime, c.IDTokenLifetime())
		assert.True(t, c.IsScopeAllowed("roles"))
		assert.False(t, c.IsScopeAllowed("other"))
	})

	t.Run("missing client", func(t *testing.T) {
		mockDB := mocks.NewMockDB(t)
		p := &Provider{storage: mockDB, idTokenLifetime: 12 * time.Minute}
		mockDB.On("GetOIDCClientByID", t.Context(), "missing").Return(nil, nil)
		c, err := p.GetClientByClientID(t.Context(), "missing")
		require.Error(t, err)
		require.Nil(t, c)
	})

	t.Run("disabled client", func(t *testing.T) {
		mockDB := mocks.NewMockDB(t)
		p := &Provider{storage: mockDB, idTokenLifetime: 12 * time.Minute}
		mockDB.On("GetOIDCClientByID", t.Context(), "disabled").Return(&model.Client{ID: "disabled"}, nil)
		c, err := p.GetClientByClientID(t.Context(), "disabled")
		require.Error(t, err)
		require.Nil(t, c)
	})
}

func TestProvider_AuthorizeClientIDSecret(t *testing.T) {
	t.Run("happy case", func(t *testing.T) {
		mockDB := mocks.NewMockDB(t)
		p := &Provider{storage: mockDB}

		hash := sha256.Sum256([]byte("hello-secret"))

		mockDB.On("GetOIDCClientByID", t.Context(), "sample-client").Return(&model.Client{
			Enabled:    true,
			SecretHash: hex.EncodeToString(hash[:]),
		}, nil)

		err := p.AuthorizeClientIDSecret(t.Context(), "sample-client", "hello-secret")
		assert.NoError(t, err)
	})

	t.Run("incorrect secret", func(t *testing.T) {
		mockDB := mocks.NewMockDB(t)
		p := &Provider{storage: mockDB}

		hash := sha256.Sum256([]byte("hello-secret"))

		mockDB.On("GetOIDCClientByID", t.Context(), "sample-client").Return(&model.Client{
			Enabled:    true,
			SecretHash: hex.EncodeToString(hash[:]),
		}, nil)

		err := p.AuthorizeClientIDSecret(t.Context(), "sample-client", "the-wrong-secret")
		assert.Error(t, err)
		assert.ErrorContains(t, err, "invalid client secret")
	})

	t.Run("disabled client", func(t *testing.T) {
		mockDB := mocks.NewMockDB(t)
		p := &Provider{storage: mockDB}

		hash := sha256.Sum256([]byte("hello-secret"))

		mockDB.On("GetOIDCClientByID", t.Context(), "sample-client").Return(&model.Client{
			Enabled:    false,
			SecretHash: hex.EncodeToString(hash[:]),
		}, nil)

		err := p.AuthorizeClientIDSecret(t.Context(), "sample-client", "hello-secret")
		assert.Error(t, err)
		assert.ErrorContains(t, err, "unknown or disabled client")
	})
}
