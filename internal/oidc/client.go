package oidc

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/lthummus/auththingie2/internal/oidc/model"
)

func (p *Provider) GetClientByClientID(ctx context.Context, clientID string) (op.Client, error) {
	c, err := p.getClient(ctx, clientID)
	if err != nil {
		return nil, err
	}
	return &client{Client: c, idTokenLifetime: p.idTokenLifetime}, nil
}

func (p *Provider) AuthorizeClientIDSecret(ctx context.Context, clientID, clientSecret string) error {
	c, err := p.getClient(ctx, clientID)
	if err != nil {
		return err
	}
	return c.ValidateSecret(clientSecret)
}

func (p *Provider) GetKeyByIDAndClientID(ctx context.Context, keyID, clientID string) (*jose.JSONWebKey, error) {
	//TODO implement me
	panic("implement me")
}

type client struct {
	*model.Client
	idTokenLifetime time.Duration
}

var _ op.Client = (*client)(nil)

func (c *client) GetID() string {
	return c.ID
}

func (c *client) RedirectURIs() []string {
	return c.AllowedRedirects
}

func (c *client) PostLogoutRedirectURIs() []string {
	return []string{}
}

func (c *client) ApplicationType() op.ApplicationType {
	return op.ApplicationTypeWeb
}

func (c *client) AuthMethod() oidc.AuthMethod {
	return oidc.AuthMethodBasic
}

func (c *client) ResponseTypes() []oidc.ResponseType {
	return []oidc.ResponseType{
		oidc.ResponseTypeCode,
	}
}

func (c *client) GrantTypes() []oidc.GrantType {
	return []oidc.GrantType{
		oidc.GrantTypeCode,
	}
}

func (c *client) LoginURL(authRequestID string) string {
	return fmt.Sprintf("/oidc/login?request_id=%s", authRequestID)
}

func (c *client) AccessTokenType() op.AccessTokenType {
	return op.AccessTokenTypeBearer
}

func (c *client) IDTokenLifetime() time.Duration {
	return c.idTokenLifetime
}

func (c *client) DevMode() bool {
	return false
}

func (c *client) RestrictAdditionalIdTokenScopes() func(scopes []string) []string {
	return func(scopes []string) []string {
		return scopes
	}
}

func (c *client) RestrictAdditionalAccessTokenScopes() func(scopes []string) []string {
	return func(scopes []string) []string {
		return scopes
	}
}

func (c *client) IsScopeAllowed(scope string) bool {
	return slices.Contains(c.Scopes, scope)
}

func (c *client) IDTokenUserinfoClaimsAssertion() bool {
	return true
}

func (c *client) ClockSkew() time.Duration {
	return 10 * time.Second
}
