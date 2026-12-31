package oidc

import (
	"time"

	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

var _ op.AuthRequest = (*authRequest)(nil)

type authRequest struct {
	id        string
	request   *oidc.AuthRequest
	createdAt time.Time
	expiresAt time.Time

	subject  string
	authTime time.Time
	amr      []string
	complete bool
	code     string
}

func (a *authRequest) GetID() string {
	return a.id
}

func (a *authRequest) GetACR() string {
	return ""
}

func (a *authRequest) GetAMR() []string {
	return a.amr
}

func (a *authRequest) GetAudience() []string {
	return []string{a.request.ClientID}
}

func (a *authRequest) GetAuthTime() time.Time {
	return a.authTime
}

func (a *authRequest) GetClientID() string {
	return a.request.ClientID
}

func (a *authRequest) GetCodeChallenge() *oidc.CodeChallenge {
	if a.request.CodeChallenge == "" {
		return nil
	}

	return &oidc.CodeChallenge{
		Challenge: a.request.CodeChallenge,
		Method:    a.request.CodeChallengeMethod,
	}
}

func (a *authRequest) GetNonce() string {
	return a.request.Nonce
}

func (a *authRequest) GetRedirectURI() string {
	return a.request.RedirectURI
}

func (a *authRequest) GetResponseType() oidc.ResponseType {
	return a.request.ResponseType
}

func (a *authRequest) GetResponseMode() oidc.ResponseMode {
	return a.request.ResponseMode
}

func (a *authRequest) GetScopes() []string {
	return a.request.Scopes
}

func (a *authRequest) GetState() string {
	return a.request.State
}

func (a *authRequest) GetSubject() string {
	return a.subject
}

func (a *authRequest) Done() bool {
	return a.complete
}
