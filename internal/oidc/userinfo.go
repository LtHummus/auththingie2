package oidc

import (
	"context"
	"errors"
	"slices"

	"github.com/zitadel/oidc/v3/pkg/oidc"
)

func (p *Provider) SetUserinfoFromScopes(ctx context.Context, userinfo *oidc.UserInfo, userID, clientID string, scopes []string) error {
	u, err := p.storage.GetUserByGuid(ctx, userID)
	if err != nil {
		return err
	}

	if u == nil || u.Disabled {
		return errors.New("unknown or disabled user")
	}

	c, err := p.getClient(ctx, clientID)
	if err != nil {
		return err
	}

	userinfo.Subject = u.Id

	for _, curr := range scopes {
		if !slices.Contains(c.Scopes, curr) {
			continue
		}

		switch curr {
		case oidc.ScopeProfile:
			userinfo.PreferredUsername = u.Username

		case "roles":
			roles := make([]string, 0)
			for _, role := range u.Roles {
				if slices.Contains(c.ExposedRoles, role) {
					roles = append(roles, role)
				}
			}
			userinfo.AppendClaims("roles", roles)
		}
	}

	return nil
}

func (p *Provider) SetUserinfoFromToken(ctx context.Context, userinfo *oidc.UserInfo, tokenID, subject, origin string) error {
	token, err := p.tokenStore.get(tokenID)
	if err != nil {
		return err
	}

	if token.subject != subject {
		return errors.New("token does not belong to this subject")
	}

	return p.SetUserinfoFromScopes(ctx, userinfo, token.subject, token.clientID, token.scopes)
}

func (p *Provider) SetIntrospectionFromToken(ctx context.Context, userinfo *oidc.IntrospectionResponse, tokenID, subject, clientID string) error {
	t, err := p.tokenStore.get(tokenID)
	if err != nil {
		return err
	}

	if t.subject != subject {
		return errors.New("token does not belong to this subject")
	}

	if t.clientID != clientID {
		return errors.New("token does not belong to this client")
	}

	info := &oidc.UserInfo{}
	err = p.SetUserinfoFromScopes(ctx, info, t.subject, t.clientID, t.scopes)
	if err != nil {
		return err
	}

	userinfo.SetUserInfo(info)
	userinfo.Scope = t.scopes
	userinfo.ClientID = t.clientID
	userinfo.TokenType = oidc.BearerToken
	userinfo.Expiration = oidc.FromTime(t.expiresAt)
	userinfo.IssuedAt = oidc.FromTime(t.createdAt)
	userinfo.Audience = t.audience
	userinfo.Issuer = p.issuer

	return nil
}

func (p *Provider) GetPrivateClaimsFromScopes(ctx context.Context, userID, clientID string, scopes []string) (map[string]any, error) {
	return nil, nil
}

func (p *Provider) ValidateJWTProfileScopes(ctx context.Context, userID string, scopes []string) ([]string, error) {
	return nil, oidc.ErrUnsupportedGrantType()
}
