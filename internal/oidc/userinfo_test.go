package oidc

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/zitadel/oidc/v3/pkg/oidc"

	"github.com/lthummus/auththingie2/internal/mocks"
	"github.com/lthummus/auththingie2/internal/oidc/model"
	"github.com/lthummus/auththingie2/internal/user"
)

func TestProvider_SetUserinfoFromScopes(t *testing.T) {
	t.Run("happy case", func(t *testing.T) {
		mockDB := mocks.NewMockDB(t)
		p := &Provider{
			storage: mockDB,
		}

		mockDB.On("GetUserByGuid", t.Context(), "sample-id").Return(&user.User{
			Id:       "sample-id",
			Username: "admin",
			Roles:    []string{"a", "b"},
		}, nil)
		mockDB.On("GetOIDCClientByID", t.Context(), "sample-client").Return(&model.Client{
			Enabled:      true,
			Scopes:       []string{"openid", "profile"},
			ExposedRoles: []string{"a"},
		}, nil)

		ui := &oidc.UserInfo{}
		err := p.SetUserinfoFromScopes(t.Context(), ui, "sample-id", "sample-client", []string{"openid", "profile"})
		require.NoError(t, err)

		assert.Equal(t, "sample-id", ui.Subject)
		assert.Equal(t, "admin", ui.PreferredUsername)
		assert.Empty(t, ui.Claims["roles"])
	})

	t.Run("with roles", func(t *testing.T) {
		mockDB := mocks.NewMockDB(t)
		p := &Provider{
			storage: mockDB,
		}

		mockDB.On("GetUserByGuid", t.Context(), "sample-id").Return(&user.User{
			Id:       "sample-id",
			Username: "admin",
			Roles:    []string{"a", "b"},
		}, nil)
		mockDB.On("GetOIDCClientByID", t.Context(), "sample-client").Return(&model.Client{
			Enabled:      true,
			Scopes:       []string{"openid", "profile", "roles"},
			ExposedRoles: []string{"a"},
		}, nil)

		ui := &oidc.UserInfo{}
		err := p.SetUserinfoFromScopes(t.Context(), ui, "sample-id", "sample-client", []string{"openid", "profile", "roles"})
		require.NoError(t, err)

		assert.Equal(t, "sample-id", ui.Subject)
		assert.Equal(t, "admin", ui.PreferredUsername)
		assert.Equal(t, []string{"a"}, ui.Claims["roles"])
	})
}

func TestProvider_SetIntrospectionFromToken(t *testing.T) {
	t.Run("happy case", func(t *testing.T) {
		mockDB := mocks.NewMockDB(t)
		p := &Provider{
			storage:    mockDB,
			tokenStore: newTokenStore(),
		}

		mockDB.On("GetUserByGuid", t.Context(), "subject").Return(&user.User{
			Id:       "subject",
			Username: "admin",
			Roles:    []string{"a", "b"},
		}, nil)
		mockDB.On("GetOIDCClientByID", t.Context(), "clientID").Return(&model.Client{
			Enabled:      true,
			Scopes:       []string{"openid", "profile", "roles"},
			ExposedRoles: []string{"a"},
		}, nil)

		p.tokenStore.put(testAccessToken("aaa", "subject", "clientID"))

		ui := &oidc.IntrospectionResponse{}
		err := p.SetIntrospectionFromToken(t.Context(), ui, "aaa", "subject", "clientID")
		require.NoError(t, err)

		assert.Equal(t, "subject", ui.Subject)
		assert.Equal(t, "clientID", ui.ClientID)
	})

	t.Run("wrong subject", func(t *testing.T) {
		p := &Provider{
			tokenStore: newTokenStore(),
		}

		p.tokenStore.put(testAccessToken("aaa", "subject", "clientID"))

		err := p.SetIntrospectionFromToken(t.Context(), &oidc.IntrospectionResponse{}, "aaa", "wrong-subject", "clientID")
		require.Error(t, err)
		assert.ErrorContains(t, err, "token does not belong to this subject")
	})

	t.Run("wrong client", func(t *testing.T) {
		p := &Provider{
			tokenStore: newTokenStore(),
		}

		p.tokenStore.put(testAccessToken("aaa", "subject", "clientID"))

		err := p.SetIntrospectionFromToken(t.Context(), &oidc.IntrospectionResponse{}, "aaa", "subject", "wrong-clientID")
		require.Error(t, err)
		assert.ErrorContains(t, err, "token does not belong to this client")
	})
}
