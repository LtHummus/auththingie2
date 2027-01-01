package oidc

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"
)

var (
	errAccessTokenNotFound = errors.New("access token not found or expired")
)

type accessToken struct {
	id        string
	subject   string
	clientID  string
	audience  []string
	scopes    []string
	createdAt time.Time
	expiresAt time.Time
}

func (at accessToken) clone() accessToken {
	at.audience = slices.Clone(at.audience)
	at.scopes = slices.Clone(at.scopes)
	return at
}

type tokenStore struct {
	lock        sync.Mutex
	tokens      map[string]accessToken
	nextCleanup time.Time
}

func newTokenStore() *tokenStore {
	return &tokenStore{
		tokens:      map[string]accessToken{},
		nextCleanup: time.Now().Add(1 * time.Minute),
	}
}

func (ts *tokenStore) put(token accessToken) {
	ts.lock.Lock()
	defer ts.lock.Unlock()

	now := time.Now()
	if !now.Before(ts.nextCleanup) {
		ts.cleanupLocked(now)
		ts.nextCleanup = now.Add(1 * time.Minute)
	}

	ts.tokens[token.id] = token.clone()
}

func (ts *tokenStore) get(id string) (accessToken, error) {
	ts.lock.Lock()
	defer ts.lock.Unlock()

	at, ok := ts.tokens[id]
	if !ok || !time.Now().Before(at.expiresAt) {
		return accessToken{}, errAccessTokenNotFound
	}

	return at.clone(), nil
}

func (ts *tokenStore) revoke(id string, clientID string) error {
	ts.lock.Lock()
	defer ts.lock.Unlock()

	at, ok := ts.tokens[id]
	if !ok {
		return nil
	}

	if at.clientID != clientID {
		return fmt.Errorf("token belongs to another client")
	}

	delete(ts.tokens, id)
	return nil
}

func (ts *tokenStore) revokeAll(subject string, clientID string) {
	ts.lock.Lock()
	defer ts.lock.Unlock()

	maps.DeleteFunc(ts.tokens, func(_ string, at accessToken) bool {
		return at.subject == subject && at.clientID == clientID
	})
}

func (ts *tokenStore) cleanup() {
	ts.lock.Lock()
	defer ts.lock.Unlock()

	now := time.Now()
	ts.cleanupLocked(now)
}

func (ts *tokenStore) cleanupLocked(now time.Time) {
	maps.DeleteFunc(ts.tokens, func(_ string, at accessToken) bool {
		return !now.Before(at.expiresAt)
	})
}
