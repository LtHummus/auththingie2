package oidc

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/lthummus/auththingie2/internal/mocks"
	"github.com/lthummus/auththingie2/internal/oidc/model"
)

func TestProvider_GetClientByClientID(t *testing.T) {
	mockDB := mocks.NewMockDB(t)
	p := &Provider{clientStore: mockDB, idTokenLifetime: 12 * time.Minute}
	record := &model.Client{ID: "app", Enabled: true, AllowedRedirects: []string{"https://app.example.com/callback"}, Scopes: []string{"roles"}}
	mockDB.On("GetOIDCClientByID", t.Context(), "app").Return(record, nil)
	mockDB.On("GetOIDCClientByID", t.Context(), "missing").Return(nil, nil)
	mockDB.On("GetOIDCClientByID", t.Context(), "disabled").Return(&model.Client{ID: "disabled"}, nil)

	c, err := p.GetClientByClientID(t.Context(), "app")
	require.NoError(t, err)
	require.Equal(t, record.ID, c.GetID())
	require.Equal(t, record.AllowedRedirects, c.RedirectURIs())
	require.Equal(t, p.idTokenLifetime, c.IDTokenLifetime())
	require.True(t, c.IsScopeAllowed("roles"))
	require.False(t, c.IsScopeAllowed("other"))

	for _, id := range []string{"missing", "disabled"} {
		c, err := p.GetClientByClientID(t.Context(), id)
		require.Error(t, err)
		require.True(t, c == nil, "expected a nil interface for %s", id)
	}
}
