package oidc

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/zitadel/oidc/v3/pkg/oidc"
)

func pendingRequest(t *testing.T, p *Provider) string {
	t.Helper()
	req, err := p.CreateAuthRequest(t.Context(), &oidc.AuthRequest{ClientID: "app"}, "")
	require.NoError(t, err)
	return req.GetID()
}

func TestAuthCodeExchange(t *testing.T) {
	ctx := t.Context()
	p := &Provider{authRequests: newAuthRequestStore()}
	id := pendingRequest(t, p)
	require.Error(t, p.SaveAuthCode(ctx, id, "code"))
	require.NoError(t, p.CompleteAuthRequest(id, "alice", time.Now(), nil))
	require.Error(t, p.SaveAuthCode(ctx, id, ""))
	require.NoError(t, p.SaveAuthCode(ctx, id, "code"))
	require.Error(t, p.SaveAuthCode(ctx, id, "second"))
	_, err := p.AuthRequestByCode(ctx, "unknown")
	require.ErrorIs(t, err, errAuthCodeNotFound)

	req, err := p.AuthRequestByCode(ctx, "code")
	require.NoError(t, err)
	require.Equal(t, id, req.GetID())
	require.Equal(t, "alice", req.GetSubject())
	require.Equal(t, "app", req.GetClientID())
	require.True(t, req.Done())
	require.NoError(t, p.DeleteAuthRequest(ctx, id))
	_, err = p.AuthRequestByCode(ctx, "code")
	require.ErrorIs(t, err, errAuthCodeNotFound)
	require.Error(t, p.SaveAuthCode(ctx, id, "another"))
}

func TestAuthCodeDeletion(t *testing.T) {
	ctx := t.Context()
	p := &Provider{authRequests: newAuthRequestStore()}
	id := pendingRequest(t, p)
	other := pendingRequest(t, p)
	for _, requestID := range []string{id, other} {
		require.NoError(t, p.CompleteAuthRequest(requestID, "alice", time.Now(), nil))
	}
	require.NoError(t, p.SaveAuthCode(ctx, id, "code"))
	require.Error(t, p.SaveAuthCode(ctx, other, "code"))
	require.NoError(t, p.DeleteAuthRequest(ctx, id))
	_, err := p.AuthRequestByCode(ctx, "code")
	require.ErrorIs(t, err, errAuthCodeNotFound)
	_, err = p.AuthRequestByID(ctx, other)
	require.NoError(t, err)
}

func TestAuthCodeExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		p := &Provider{authRequests: newAuthRequestStore()}
		expired := pendingRequest(t, p)
		require.NoError(t, p.CompleteAuthRequest(expired, "alice", time.Now(), nil))
		time.Sleep(AuthRequestLifetime)
		require.ErrorIs(t, p.SaveAuthCode(ctx, expired, "late"), errAuthRequestNotFound)
		id := pendingRequest(t, p)
		require.NotContains(t, p.authRequests.requests, expired)
		require.NoError(t, p.CompleteAuthRequest(id, "alice", time.Now(), nil))
		require.NoError(t, p.SaveAuthCode(ctx, id, "code"))
		time.Sleep(AuthCodeLifetime)
		_, err := p.AuthRequestByCode(ctx, "code")
		require.ErrorIs(t, err, errAuthCodeNotFound)
	})
}

func TestAuthCodeConcurrentExchange(t *testing.T) {
	ctx := t.Context()
	p := &Provider{authRequests: newAuthRequestStore()}
	id := pendingRequest(t, p)
	require.NoError(t, p.CompleteAuthRequest(id, "alice", time.Now(), nil))
	require.NoError(t, p.SaveAuthCode(ctx, id, "code"))
	results := make(chan error, 10)
	for range cap(results) {
		go func() {
			_, err := p.AuthRequestByCode(ctx, "code")
			results <- err
		}()
	}
	successes := 0
	for range cap(results) {
		if err := <-results; err == nil {
			successes++
		} else {
			require.ErrorIs(t, err, errAuthCodeNotFound)
		}
	}
	require.Equal(t, 1, successes)
}
