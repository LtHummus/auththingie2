package oidc

import (
	"errors"
	"slices"
	"sync"
	"time"
)

const (
	AuthRequestLifetime = 10 * time.Minute
	AuthCodeLifetime    = time.Minute
)

var (
	errAuthRequestNotFound = errors.New("auth request not found")
	errAuthCodeNotFound    = errors.New("auth code not found")
)

type authRequestStore struct {
	lock        sync.Mutex
	requests    map[string]*authRequest
	codes       map[string]string // code -> request ID
	nextCleanup time.Time
}

func newAuthRequestStore() *authRequestStore {
	return &authRequestStore{
		requests: map[string]*authRequest{},
		codes:    map[string]string{},
	}
}

func (ars *authRequestStore) put(req *authRequest) error {
	ars.lock.Lock()
	defer ars.lock.Unlock()

	now := time.Now()
	if !now.Before(ars.nextCleanup) {
		for id, pending := range ars.requests {
			if !now.Before(pending.expiresAt) {
				ars.deleteLocked(id)
			}
		}
		ars.nextCleanup = now.Add(time.Minute)
	}

	ars.requests[req.id] = req

	return nil
}

func (ars *authRequestStore) get(id string) (*authRequest, error) {
	ars.lock.Lock()
	defer ars.lock.Unlock()

	ar := ars.requests[id]
	if ar == nil || !time.Now().Before(ar.expiresAt) {
		return nil, errAuthRequestNotFound
	}

	snapshot := *ar
	snapshot.amr = slices.Clone(ar.amr)

	return &snapshot, nil
}

func (ars *authRequestStore) complete(id string, subject string, authTime time.Time, amr []string) error {
	ars.lock.Lock()
	defer ars.lock.Unlock()

	req := ars.requests[id]
	if req == nil || !time.Now().Before(req.expiresAt) {
		return errAuthRequestNotFound
	}

	if req.complete {
		return errors.New("auth request already completed")
	}

	req.subject = subject
	req.authTime = authTime
	req.amr = slices.Clone(amr)
	req.complete = true

	return nil
}

func (ars *authRequestStore) saveCode(id, code string) error {
	ars.lock.Lock()
	defer ars.lock.Unlock()

	req := ars.requests[id]
	now := time.Now()
	if req == nil || !now.Before(req.expiresAt) {
		return errAuthRequestNotFound
	}
	if !req.complete || req.subject == "" {
		return errors.New("auth request incomplete")
	}
	if req.code != "" {
		return errors.New("auth code already issued")
	}
	if _, exists := ars.codes[code]; code == "" || exists {
		return errors.New("invalid or duplicate auth code")
	}

	req.code = code
	req.expiresAt = now.Add(AuthCodeLifetime)
	ars.codes[code] = id
	return nil
}

func (ars *authRequestStore) consumeCode(code string) (*authRequest, error) {
	ars.lock.Lock()
	defer ars.lock.Unlock()

	id, ok := ars.codes[code]
	if !ok {
		return nil, errAuthCodeNotFound
	}
	req := ars.requests[id]

	ars.deleteLocked(id)
	if !time.Now().Before(req.expiresAt) {
		return nil, errAuthCodeNotFound
	}
	return req, nil
}

func (ars *authRequestStore) delete(id string) {
	ars.lock.Lock()
	defer ars.lock.Unlock()
	ars.deleteLocked(id)
}

func (ars *authRequestStore) deleteLocked(id string) {
	if req := ars.requests[id]; req != nil {
		delete(ars.codes, req.code)
		delete(ars.requests, id)
	}
}
