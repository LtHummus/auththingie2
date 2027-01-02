package oidc

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/zitadel/oidc/v3/pkg/oidc"
)

func TestAuthRequest_RequiresLogin(t *testing.T) {
	now := time.Date(1997, time.August, 29, 6, 14, 0, 0, time.UTC)

	tests := []struct {
		name          string
		maxAge        *uint
		loginTime     time.Time
		requiresLogin bool
	}{
		{"no login", nil, time.Time{}, true},
		{"no max age", nil, now.Add(-1 * time.Hour), false},
		{"within max age", oidc.NewMaxAge(300), now.Add(-180 * time.Second), false},
		{"exactly max age", oidc.NewMaxAge(300), now.Add(-300 * time.Second), false},
		{"over max age", oidc.NewMaxAge(300), now.Add(-1000 * time.Second), true},
		{"login forced", oidc.NewMaxAge(0), now.Add(-1 * time.Second), true}, // zitadel sets max_age=0 when prompt=login
		{"new login", oidc.NewMaxAge(0), now.Add(10 * time.Millisecond), false},
		{"login now", oidc.NewMaxAge(0), now, false},
	}

	for _, curr := range tests {
		t.Run(curr.name, func(t *testing.T) {
			req := &authRequest{
				createdAt: now,
				request: &oidc.AuthRequest{
					MaxAge: curr.maxAge,
				},
			}

			assert.Equal(t, curr.requiresLogin, req.RequiresLogin(curr.loginTime))
		})
	}
}
