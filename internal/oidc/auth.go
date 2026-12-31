package oidc

import (
	"context"

	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

func (p *Provider) CreateAuthRequest(ctx context.Context, request *oidc.AuthRequest, s string) (op.AuthRequest, error) {
	//TODO implement me
	panic("implement me")
}

func (p *Provider) AuthRequestByID(ctx context.Context, s string) (op.AuthRequest, error) {
	//TODO implement me
	panic("implement me")
}

func (p *Provider) AuthRequestByCode(ctx context.Context, s string) (op.AuthRequest, error) {
	//TODO implement me
	panic("implement me")
}

func (p *Provider) SaveAuthCode(ctx context.Context, s string, s2 string) error {
	//TODO implement me
	panic("implement me")
}

func (p *Provider) DeleteAuthRequest(ctx context.Context, s string) error {
	//TODO implement me
	panic("implement me")
}
