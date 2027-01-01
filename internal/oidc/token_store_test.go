package oidc

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testAccessToken(id, subject, clientID string) accessToken {
	now := time.Now()
	return accessToken{
		id:        id,
		subject:   subject,
		clientID:  clientID,
		audience:  []string{clientID},
		scopes:    []string{"openid", "profile"},
		createdAt: now,
		expiresAt: now.Add(5 * time.Minute),
	}
}

func TestTokenStore_get(t *testing.T) {
	t.Run("happy case", func(t *testing.T) {
		ts := newTokenStore()
		token := testAccessToken("token", "alice", "app")
		ts.put(token)

		got, err := ts.get(token.id)
		require.NoError(t, err)
		assert.Equal(t, token, got)
	})

	t.Run("unknown token", func(t *testing.T) {
		ts := newTokenStore()
		_, err := ts.get("unknown")
		require.ErrorIs(t, err, errAccessTokenNotFound)
	})

	t.Run("expiration before cleanup", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ts := newTokenStore()
			token := testAccessToken("token", "alice", "app")
			ts.put(token)

			time.Sleep(time.Until(token.expiresAt) - time.Nanosecond)
			_, err := ts.get(token.id)
			require.NoError(t, err)

			time.Sleep(time.Nanosecond)
			_, err = ts.get(token.id)
			require.ErrorIs(t, err, errAccessTokenNotFound)

			time.Sleep(time.Second)
			_, err = ts.get(token.id)
			require.ErrorIs(t, err, errAccessTokenNotFound)
		})
	})

	t.Run("changes to input and returned slices do not affect stored token", func(t *testing.T) {
		ts := newTokenStore()
		token := testAccessToken("token", "alice", "app")
		ts.put(token)
		token.audience[0] = "other"
		token.scopes[1] = "email"

		got, err := ts.get(token.id)
		require.NoError(t, err)
		require.Equal(t, []string{"app"}, got.audience)
		require.Equal(t, []string{"openid", "profile"}, got.scopes)

		got.audience[0] = "other"
		got.scopes[1] = "email"
		again, err := ts.get(token.id)
		require.NoError(t, err)
		assert.Equal(t, []string{"app"}, again.audience)
		assert.Equal(t, []string{"openid", "profile"}, again.scopes)
	})
}

func TestTokenStore_revoke(t *testing.T) {
	t.Run("revoking twice succeeds", func(t *testing.T) {
		ts := newTokenStore()
		token := testAccessToken("token", "alice", "app")
		ts.put(token)

		require.NoError(t, ts.revoke(token.id, token.clientID))
		_, err := ts.get(token.id)
		require.ErrorIs(t, err, errAccessTokenNotFound)
		require.NoError(t, ts.revoke(token.id, token.clientID))
	})

	t.Run("another client cannot revoke the token", func(t *testing.T) {
		ts := newTokenStore()
		token := testAccessToken("token", "alice", "app")
		ts.put(token)

		require.Error(t, ts.revoke(token.id, "other"))
		got, err := ts.get(token.id)
		require.NoError(t, err)
		assert.Equal(t, token, got)
	})
}

func TestTokenStore_revokeAll(t *testing.T) {
	ts := newTokenStore()
	ts.put(testAccessToken("first", "alice", "app"))
	ts.put(testAccessToken("second", "alice", "app"))
	ts.put(testAccessToken("other-client", "alice", "other"))
	ts.put(testAccessToken("other-user", "bob", "app"))

	ts.revokeAll("alice", "app")

	for _, id := range []string{"first", "second"} {
		_, err := ts.get(id)
		require.ErrorIs(t, err, errAccessTokenNotFound)
	}
	for _, id := range []string{"other-client", "other-user"} {
		_, err := ts.get(id)
		require.NoError(t, err)
	}
}

func TestTokenStore_cleanup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ts := newTokenStore()
		short := testAccessToken("short", "alice", "app")
		short.expiresAt = time.Now().Add(30 * time.Second)
		ts.put(short)

		time.Sleep(30 * time.Second)
		ts.put(testAccessToken("valid", "alice", "app"))
		require.Contains(t, ts.tokens, short.id)

		time.Sleep(30 * time.Second)
		ts.put(testAccessToken("new", "bob", "app"))
		assert.NotContains(t, ts.tokens, short.id)
		assert.Contains(t, ts.tokens, "valid")
		assert.Contains(t, ts.tokens, "new")
	})
}
