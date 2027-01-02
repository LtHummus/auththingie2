package oidc

import (
	"context"
	"crypto/sha256"
	"net/http"
	"slices"
	"time"

	"github.com/rs/zerolog/log"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

func (p *Provider) CreateAuthRequest(ctx context.Context, request *oidc.AuthRequest, userHint string) (op.AuthRequest, error) {
	binding, ok := ctx.Value(browserBindingKey{}).(browserBinding)
	if !ok {
		return nil, oidc.ErrServerError().WithDescription("missing browser binding")
	}

	if slices.Contains(request.Prompt, "none") {
		return nil, oidc.ErrLoginRequired()
	}

	now := time.Now()

	req := &authRequest{
		id:             binding.requestID,
		request:        request,
		createdAt:      now,
		expiresAt:      now.Add(AuthRequestLifetime),
		browserBinding: sha256.Sum256([]byte(binding.secret)),
	}

	err := p.authRequests.put(req)
	if err != nil {
		return nil, err
	}

	return p.authRequests.get(req.id)
}

func (p *Provider) AuthRequestByID(ctx context.Context, id string) (op.AuthRequest, error) {
	return p.LoginRequestByID(ctx, id)
}

func (p *Provider) LoginRequestByID(ctx context.Context, id string) (LoginRequest, error) {
	req, err := p.authRequests.get(id)
	if err != nil {
		return nil, err
	}

	r, ok := ctx.Value(browserBindingRequestKey{}).(*http.Request)
	if !ok || !req.MatchesBrowser(r) {
		log.Warn().Msg("auth request requested without proper binding")
		return nil, errAuthRequestNotFound
	}
	return req, nil
}

func (p *Provider) AuthRequestByCode(ctx context.Context, code string) (op.AuthRequest, error) {
	req, err := p.authRequests.consumeCode(code)
	if err != nil {
		return nil, err
	}
	return req, nil
}

func (p *Provider) SaveAuthCode(ctx context.Context, id, code string) error {
	if err := p.authRequests.saveCode(id, code); err != nil {
		return err
	}
	if cleanup, ok := ctx.Value(browserBindingCleanupKey{}).(func(string)); ok {
		cleanup(id)
	}
	return nil
}

func (p *Provider) DeleteAuthRequest(ctx context.Context, id string) error {
	p.authRequests.delete(id)
	return nil
}
