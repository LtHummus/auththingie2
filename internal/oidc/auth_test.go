package oidc

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/zitadel/oidc/v3/pkg/oidc"
)

func startBoundRequest(t *testing.T, p *Provider, request *oidc.AuthRequest) (string, *http.Cookie) {
	t.Helper()
	var id string
	w := httptest.NewRecorder()
	BrowserBinding(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		req, err := p.CreateAuthRequest(r.Context(), request, "")
		require.NoError(t, err)
		id = req.GetID()
	})).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/oidc/authorize", nil))

	cookies := w.Result().Cookies()
	require.Len(t, cookies, 1)
	require.Equal(t, browserCookieName(id), cookies[0].Name)
	return id, cookies[0]
}

func serveBoundRequest(path string, cookies []*http.Cookie, handler http.HandlerFunc) *http.Response {
	r := httptest.NewRequest(http.MethodGet, path, nil)
	for _, cookie := range cookies {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	RequireBrowserBinding(handler).ServeHTTP(w, r)
	return w.Result()
}

func TestProvider_AuthRequestByIDBrowserBinding(t *testing.T) {
	p := &Provider{authRequests: newAuthRequestStore()}
	id, cookie := startBoundRequest(t, p, &oidc.AuthRequest{ClientID: "app"})
	otherID, other := startBoundRequest(t, p, &oidc.AuthRequest{ClientID: "app"})
	require.NotEqual(t, id, otherID)

	_, err := p.AuthRequestByID(t.Context(), id)
	require.ErrorIs(t, err, errAuthRequestNotFound)

	for _, tc := range []struct {
		name    string
		cookies []*http.Cookie
		wantErr error
	}{
		{"missing cookie", nil, errAuthRequestNotFound},
		{"other attempt", []*http.Cookie{other}, errAuthRequestNotFound},
		{"wrong secret", []*http.Cookie{{Name: cookie.Name, Value: other.Value}}, errAuthRequestNotFound},
		{"both attempts active", []*http.Cookie{other, cookie}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			serveBoundRequest("/oidc/authorize/callback", tc.cookies, func(w http.ResponseWriter, r *http.Request) {
				req, err := p.AuthRequestByID(r.Context(), id)
				require.ErrorIs(t, err, tc.wantErr)
				if tc.wantErr == nil {
					assert.Equal(t, id, req.GetID())
					second, err := p.AuthRequestByID(r.Context(), otherID)
					require.NoError(t, err)
					assert.Equal(t, otherID, second.GetID())
				}
			})
		})
	}
}

func requireBindingCleared(t *testing.T, resp *http.Response, original *http.Cookie) {
	t.Helper()
	cookies := resp.Cookies()
	require.Len(t, cookies, 1)
	c := cookies[0]
	assert.Equal(t, original.Name, c.Name)
	assert.Empty(t, c.Value)
	assert.Negative(t, c.MaxAge)
	assert.Equal(t, "/", c.Path)
	assert.Empty(t, c.Domain)
	assert.True(t, c.Secure)
	assert.True(t, c.HttpOnly)
	assert.Equal(t, http.SameSiteLaxMode, c.SameSite)
}

func TestProvider_SaveAuthCodeBrowserBinding(t *testing.T) {
	p := &Provider{authRequests: newAuthRequestStore()}
	id, cookie := startBoundRequest(t, p, &oidc.AuthRequest{ClientID: "app"})
	_, other := startBoundRequest(t, p, &oidc.AuthRequest{ClientID: "app"})
	require.NoError(t, p.CompleteAuthRequest(id, "alice", time.Now(), nil))

	resp := serveBoundRequest("/oidc/authorize/callback?id="+id, []*http.Cookie{other, cookie}, func(w http.ResponseWriter, r *http.Request) {
		_, err := p.AuthRequestByID(r.Context(), id)
		require.NoError(t, err)
		require.Error(t, p.SaveAuthCode(r.Context(), id, ""))
		require.Empty(t, w.Header().Values("Set-Cookie"))
		require.NoError(t, p.SaveAuthCode(r.Context(), id, "code"))
	})
	requireBindingCleared(t, resp, cookie)
}

func TestProvider_DenyAuthRequest(t *testing.T) {
	p := &Provider{
		issuer:       "https://auth.example.com",
		authRequests: newAuthRequestStore(),
	}

	zp, err := newZitadelProvider(p, p.issuer, [32]byte{}, "test-key")
	require.NoError(t, err)
	p.zitadelProvider = zp

	id, cookie := startBoundRequest(t, p, &oidc.AuthRequest{
		ClientID:     "sample-client",
		RedirectURI:  "https://app.example.com/callback",
		ResponseType: oidc.ResponseTypeCode,
		State:        "some-random-state",
	})

	resp := serveBoundRequest("/oidc/login", []*http.Cookie{cookie}, func(w http.ResponseWriter, r *http.Request) {
		req, err := p.AuthRequestByID(r.Context(), id)
		require.NoError(t, err)
		p.DenyAuthRequest(w, r, req)
	})

	require.Equal(t, http.StatusFound, resp.StatusCode)
	requireBindingCleared(t, resp, cookie)

	redirectTo, err := resp.Location()
	require.NoError(t, err)

	assert.Equal(t, "https", redirectTo.Scheme)
	assert.Equal(t, "app.example.com", redirectTo.Host)
	assert.Equal(t, "/callback", redirectTo.Path)

	q := redirectTo.Query()
	assert.Equal(t, "access_denied", q.Get("error"))
	assert.NotEmpty(t, q.Get("error_description"))
	assert.Equal(t, "some-random-state", q.Get("state"))
	assert.False(t, q.Has("code"))

	_, err = p.authRequests.get(id)
	assert.ErrorIs(t, err, errAuthRequestNotFound)
}
