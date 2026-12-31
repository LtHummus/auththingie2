package oidc

import (
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func generateTestKey(t *testing.T) *SigningKey {
	t.Helper()

	k, err := NewSigningKey(2048) // use smaller keys for tests to save our poor entropy for someone else
	require.NoError(t, err)

	return k
}

func TestProvider_SigningKey(t *testing.T) {
	t.Run("happy case", func(t *testing.T) {
		k := generateTestKey(t)
		p := &Provider{activeKey: *k}

		sk, err := p.SigningKey(t.Context())
		require.NoError(t, err)

		assert.Equal(t, k.privateKey, sk.Key())
		assert.Equal(t, jose.RS256, sk.SignatureAlgorithm())
		assert.Equal(t, k.id, sk.ID())
	})
}

func TestProvider_KeySet(t *testing.T) {
	t.Run("only an active key", func(t *testing.T) {
		ak := generateTestKey(t)
		p := &Provider{activeKey: *ak}

		ks, err := p.KeySet(t.Context())
		require.NoError(t, err)

		require.Len(t, ks, 1)
		assert.Equal(t, ak.publicKey, ks[0].Key())
		assert.Equal(t, ak.id, ks[0].ID())
		assert.Equal(t, "sig", ks[0].Use())
	})

	t.Run("active key and some older keys", func(t *testing.T) {
		ak := generateTestKey(t)
		k1 := generateTestKey(t)
		k2 := generateTestKey(t)
		k3 := generateTestKey(t)

		k1.retiredAt = new(time.Now().Add(-1 * time.Hour))
		k1.expiresAt = new(time.Now().Add(2 * time.Hour))
		k2.retiredAt = new(time.Now().Add(-2 * time.Hour))
		k2.expiresAt = new(time.Now().Add(1 * time.Hour))
		k3.retiredAt = new(time.Now().Add(-3 * time.Hour))
		k3.expiresAt = new(time.Now().Add(-2 * time.Hour))

		p := &Provider{
			activeKey: *ak,
			otherKeys: []SigningKey{*k1, *k2, *k3},
		}

		ks, err := p.KeySet(t.Context())
		require.NoError(t, err)
		require.Len(t, ks, 3) // expired key should not be here

		// active key first
		assert.Equal(t, ak.publicKey, ks[0].Key())
		assert.Equal(t, ak.id, ks[0].ID())
		assert.Equal(t, "sig", ks[0].Use())
		assert.Equal(t, jose.RS256, ks[0].Algorithm())

		// others copied in order
		assert.Equal(t, k1.publicKey, ks[1].Key())
		assert.Equal(t, k1.id, ks[1].ID())
		assert.Equal(t, "sig", ks[1].Use())
		assert.Equal(t, jose.RS256, ks[1].Algorithm())

		assert.Equal(t, k2.publicKey, ks[2].Key())
		assert.Equal(t, k2.id, ks[2].ID())
		assert.Equal(t, "sig", ks[2].Use())
		assert.Equal(t, jose.RS256, ks[2].Algorithm())

	})
}
