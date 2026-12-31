package oidc

import "github.com/zitadel/oidc/v3/pkg/op"

func newZitadelProvider(storage op.Storage, issuer string, key [32]byte, keyId string, extraOptions ...op.Option) (*op.Provider, error) {
	cfg := &op.Config{
		CryptoKey:   key,
		CryptoKeyId: keyId,

		DefaultLogoutRedirectURI: issuer, // TODO: this may be unsafe, fix

		CodeMethodS256:              true,
		AuthMethodPost:              true,
		AuthMethodPrivateKeyJWT:     false,
		GrantTypeRefreshToken:       false,
		RequestObjectSupported:      false,
		ResourceIndicatorsSupported: false,
	}

	handler, err := op.NewProvider(cfg, storage, op.StaticIssuer(issuer), append([]op.Option{
		op.WithCustomAuthEndpoint(op.NewEndpoint("oidc/authorize")),
		op.WithCustomTokenEndpoint(op.NewEndpoint("oidc/token")),
		op.WithCustomUserinfoEndpoint(op.NewEndpoint("oidc/userinfo")),
		op.WithCustomRevocationEndpoint(op.NewEndpoint("oidc/revoke")),
		op.WithCustomEndSessionEndpoint(op.NewEndpoint("oidc/logout")),
		op.WithCustomKeysEndpoint(op.NewEndpoint("oidc/jwks")),
		op.WithCustomIntrospectionEndpoint(op.NewEndpoint("oidc/introspect")),
		op.WithCustomDeviceAuthorizationEndpoint(op.NewEndpoint("oidc/device")),
		op.WithAllowInsecure(),
	}, extraOptions...)...)
	if err != nil {
		return nil, err
	}

	return handler, nil
}
