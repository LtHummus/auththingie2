package oidc

import (
	"context"

	"github.com/go-jose/go-jose/v4"
	"github.com/zitadel/oidc/v3/pkg/op"
)

func (p *Provider) GetClientByClientID(ctx context.Context, clientID string) (op.Client, error) {
	//TODO implement me
	panic("implement me")
}

func (p *Provider) AuthorizeClientIDSecret(ctx context.Context, clientID, clientSecret string) error {
	//TODO implement me
	panic("implement me")
}

func (p *Provider) GetKeyByIDAndClientID(ctx context.Context, keyID, clientID string) (*jose.JSONWebKey, error) {
	//TODO implement me
	panic("implement me")
}
