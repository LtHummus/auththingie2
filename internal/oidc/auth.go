package oidc

import (
	"context"
	"crypto/rand"
	"slices"
	"time"

	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

func (p *Provider) CreateAuthRequest(ctx context.Context, request *oidc.AuthRequest, userHint string) (op.AuthRequest, error) {
	if slices.Contains(request.Prompt, "none") {
		return nil, oidc.ErrLoginRequired()
	}

	now := time.Now()

	req := &authRequest{
		id:        rand.Text(),
		request:   request,
		createdAt: now,
		expiresAt: now.Add(AuthRequestLifetime),
	}

	err := p.authRequests.put(req)
	if err != nil {
		return nil, err
	}

	return p.authRequests.get(req.id)
}

func (p *Provider) AuthRequestByID(ctx context.Context, id string) (op.AuthRequest, error) {
	return p.authRequests.get(id)
}

func (p *Provider) AuthRequestByCode(ctx context.Context, code string) (op.AuthRequest, error) {
	req, err := p.authRequests.consumeCode(code)
	if err != nil {
		return nil, err
	}
	return req, nil
}

func (p *Provider) SaveAuthCode(ctx context.Context, id, code string) error {
	return p.authRequests.saveCode(id, code)
}

func (p *Provider) DeleteAuthRequest(ctx context.Context, id string) error {
	p.authRequests.delete(id)
	return nil
}
