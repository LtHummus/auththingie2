package oidc

import (
	"regexp"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/lthummus/auththingie2/internal/mocks"
)

func TestProvider_CreateAccessToken(t *testing.T) {
	t.Run("happy case", func(t *testing.T) {
		p := &Provider{
			tokenStore:          newTokenStore(),
			accessTokenLifetime: 1 * time.Hour,
		}

		req := mocks.NewMockOIDCAuthRequest(t)
		req.On("GetSubject").Return("test-subject")
		req.On("GetClientID").Return("sample-client")
		req.On("GetAudience").Return([]string{"sample-client"})
		req.On("GetScopes").Return([]string{"openid", "profile"})

		token, exp, err := p.CreateAccessToken(t.Context(), req)
		require.NoError(t, err)

		assert.WithinDuration(t, time.Now().Add(1*time.Hour), exp, 30*time.Second)
		assert.Regexp(t, regexp.MustCompile(`^[A-Z0-9]+$`), token)

		storedToken, err := p.tokenStore.get(token)
		require.NoError(t, err)

		assert.Equal(t, token, storedToken.id)
		assert.Equal(t, "test-subject", storedToken.subject)
		assert.Equal(t, "sample-client", storedToken.clientID)
		assert.Equal(t, []string{"sample-client"}, storedToken.audience)
		assert.Equal(t, []string{"openid", "profile"}, storedToken.scopes)
		assert.Equal(t, exp, storedToken.expiresAt)
		assert.WithinDuration(t, time.Now(), storedToken.createdAt, 30*time.Second)
	})
}

func TestProvider_CreateAccessAndRefreshTokens(t *testing.T) {
	t.Run("this is not supported", func(t *testing.T) {
		p := &Provider{}

		req := mocks.NewMockOIDCAuthRequest(t)
		at, rt, exp, err := p.CreateAccessAndRefreshTokens(t.Context(), req, "")
		assert.Empty(t, at)
		assert.Empty(t, rt)
		assert.Zero(t, exp)
		assert.Error(t, err)
	})
}

func TestProvider_TokenRequestByRefreshToken(t *testing.T) {
	t.Run("this is not supported", func(t *testing.T) {
		p := &Provider{}

		res, err := p.TokenRequestByRefreshToken(t.Context(), "")
		assert.Nil(t, res)
		assert.Error(t, err)
	})
}
