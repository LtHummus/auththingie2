package oidc

import (
	"crypto/sha256"
	"crypto/subtle"
	"net/http"
	"time"

	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

type LoginRequest interface {
	op.AuthRequest
	RequiresLogin(loginTime time.Time) bool
}

var _ LoginRequest = (*authRequest)(nil)

type authRequest struct {
	id        string
	request   *oidc.AuthRequest
	createdAt time.Time
	expiresAt time.Time

	browserBinding [32]byte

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

func (a *authRequest) MatchesBrowser(r *http.Request) bool {
	cookie, err := r.Cookie(browserCookieName(a.id))
	if err != nil {
		return false
	}

	hash := sha256.Sum256([]byte(cookie.Value))
	return subtle.ConstantTimeCompare(hash[:], a.browserBinding[:]) == 1
}

func (a *authRequest) RequiresLogin(loginTime time.Time) bool {
	if loginTime.IsZero() {
		return true
	}

	maxAge := a.request.MaxAge
	if maxAge == nil {
		return false
	}

	if !loginTime.Before(a.createdAt) {
		return false
	}

	if *maxAge == 0 {
		return true
	}

	return a.createdAt.Sub(loginTime).Seconds() > float64(*maxAge)
}
