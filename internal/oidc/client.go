package oidc

import "time"

type Client struct {
	ID              string
	Name            string
	SecretHash      string
	SecretTimestamp time.Time
	Enabled         bool
	AllowAllUsers   bool
	RedirectURIs    []string
	AllowedRoles    []string
	ExposedRoles    []string
	Scopes          []string
	CreatedAt       time.Time
	UpdatedAt       time.Time
}
