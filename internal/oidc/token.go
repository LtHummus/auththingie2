package oidc

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"time"

	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

func (p *Provider) CreateAccessToken(ctx context.Context, request op.TokenRequest) (accessTokenID string, expiration time.Time, err error) {
	now := time.Now()
	expires := now.Add(p.accessTokenLifetime)

	authReq, ok := request.(op.AuthRequest)
	if !ok {
		return "", time.Time{}, errors.New("unrecognized auth request")
	}

	at := accessToken{
		id:        rand.Text(),
		subject:   request.GetSubject(),
		clientID:  authReq.GetClientID(),
		audience:  authReq.GetAudience(),
		scopes:    request.GetScopes(),
		createdAt: now,
		expiresAt: expires,
	}

	p.tokenStore.put(at)

	return at.id, expires, nil
}

func (p *Provider) CreateAccessAndRefreshTokens(ctx context.Context, request op.TokenRequest, currentRefreshToken string) (accessTokenID string, newRefreshToken string, expiration time.Time, err error) {
	return "", "", time.Time{}, fmt.Errorf("refresh tokens not supported")
}

func (p *Provider) TokenRequestByRefreshToken(ctx context.Context, refreshToken string) (op.RefreshTokenRequest, error) {
	return nil, op.ErrInvalidRefreshToken
}

func (p *Provider) TerminateSession(ctx context.Context, userID string, clientID string) error {
	p.tokenStore.revokeAll(userID, clientID)
	return nil
}

func (p *Provider) RevokeToken(ctx context.Context, tokenOrTokenID string, userID string, clientID string) *oidc.Error {
	err := p.tokenStore.revoke(tokenOrTokenID, clientID)
	if err != nil {
		return oidc.ErrInvalidClient().WithDescription("token was not issued for this client")
	}

	return nil
}

func (p *Provider) GetRefreshTokenInfo(ctx context.Context, clientID string, token string) (userID string, tokenID string, err error) {
	return "", "", op.ErrInvalidRefreshToken
}
