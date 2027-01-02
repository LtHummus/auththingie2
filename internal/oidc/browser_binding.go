package oidc

import (
	"context"
	"crypto/rand"
	"fmt"
	"net/http"
)

type browserBindingKey struct{}

type browserBindingRequestKey struct{}
type browserBindingCleanupKey struct{}

type browserBinding struct {
	requestID string
	secret    string
}

func BrowserBinding(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// we want to name the cookie after the request ID (so multiple requests can be in flight at once), but unfortunately,
		// we're here before a request ID is generated so as a small hack, generate a random string here that we can
		// later use as the request ID
		binding := browserBinding{
			requestID: rand.Text(),
			secret:    rand.Text(),
		}

		cookie := browserBindingCookie(binding.requestID)
		cookie.Value = binding.secret
		cookie.MaxAge = int(AuthRequestLifetime.Seconds())
		http.SetCookie(w, cookie)

		ctx := context.WithValue(r.Context(), browserBindingKey{}, binding)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func RequireBrowserBinding(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := context.WithValue(r.Context(), browserBindingRequestKey{}, r)
		ctx = context.WithValue(ctx, browserBindingCleanupKey{}, func(id string) {
			clearBrowserBinding(w, id)
		})
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func browserBindingCookie(requestID string) *http.Cookie {
	return &http.Cookie{
		Name:     browserCookieName(requestID),
		Path:     "/",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	}
}

func clearBrowserBinding(w http.ResponseWriter, requestID string) {
	cookie := browserBindingCookie(requestID)
	cookie.MaxAge = -1
	http.SetCookie(w, cookie)
}

func browserCookieName(requestID string) string {
	return fmt.Sprintf("__Host-oidc-binding-%s", requestID)
}
