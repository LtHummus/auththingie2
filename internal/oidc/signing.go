package oidc

import (
	"context"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/zitadel/oidc/v3/pkg/op"
)

type activeKey struct {
	k *SigningKey
}

func (s *activeKey) SignatureAlgorithm() jose.SignatureAlgorithm {
	return jose.RS256
}

func (s *activeKey) Key() any {
	return s.k.privateKey
}

func (s *activeKey) ID() string {
	return s.k.id
}

type pubKey struct {
	k *SigningKey
}

func (p *pubKey) ID() string {
	return p.k.id
}

func (p *pubKey) Algorithm() jose.SignatureAlgorithm {
	return jose.RS256
}

func (p *pubKey) Use() string {
	return "sig"
}

func (p *pubKey) Key() any {
	return p.k.publicKey
}

func (p *Provider) SigningKey(ctx context.Context) (op.SigningKey, error) {
	return &activeKey{
		k: &p.activeKey,
	}, nil
}

func (p *Provider) SignatureAlgorithms(ctx context.Context) ([]jose.SignatureAlgorithm, error) {
	return []jose.SignatureAlgorithm{
		jose.RS256,
	}, nil
}

func (p *Provider) KeySet(ctx context.Context) ([]op.Key, error) {
	now := time.Now()

	ret := make([]op.Key, 0, len(p.otherKeys)+1)
	ret = append(ret, &pubKey{k: &p.activeKey})
	for _, curr := range p.otherKeys {
		if curr.expiresAt != nil && now.After(*curr.expiresAt) {
			continue
		}
		ret = append(ret, &pubKey{k: &curr})
	}
	return ret, nil
}
