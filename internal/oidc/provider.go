package oidc

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/rs/zerolog/log"
	"github.com/spf13/viper"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/lthummus/auththingie2/internal/config"
	"github.com/lthummus/auththingie2/internal/encryption"
	"github.com/lthummus/auththingie2/internal/oidc/model"
	"github.com/lthummus/auththingie2/internal/user"
)

const (
	RSAKeySizeBits = 4096

	DefaultIDTokenLifetime     = 5 * time.Minute
	DefaultAccessTokenLifetime = 5 * time.Minute
)

type KeyStore interface {
	GetOIDCSigningKeys(ctx context.Context) ([]model.KeyRecord, error)
	PutOIDCSigningKey(ctx context.Context, key *model.KeyRecord) error
}

type ClientStore interface {
	GetOIDCClientByID(ctx context.Context, id string) (*model.Client, error)
}

type UserStore interface {
	GetUserByGuid(ctx context.Context, guid string) (*user.User, error)
}

type Storage interface {
	KeyStore
	ClientStore
	UserStore
}

type Provider struct {
	storage             Storage
	encryptor           *encryption.Encryptor
	activeKey           SigningKey
	otherKeys           []SigningKey
	issuer              string
	idTokenLifetime     time.Duration
	accessTokenLifetime time.Duration
	zitadelProvider     *op.Provider
	authRequests        *authRequestStore
	tokenStore          *tokenStore
}

func (p *Provider) getClient(ctx context.Context, clientID string) (*model.Client, error) {
	c, err := p.storage.GetOIDCClientByID(ctx, clientID)
	if err != nil {
		return nil, err
	}

	if c == nil || !c.Enabled {
		return nil, fmt.Errorf("oidc: unknown or disabled client")
	}

	return c, nil
}

func (p *Provider) sortSigningKeys(keys []model.KeyRecord) error {
	var oldKeys []SigningKey
	var currentKey *SigningKey

	for _, curr := range keys {
		if curr.ExpiresAt == nil && curr.RetiredAt == nil {
			ak, err := FromKeyRecord(&curr, p.encryptor)
			if err != nil {
				return err
			}
			if currentKey != nil {
				return fmt.Errorf("oidc: sortSigningKeys: there's more than one active key")
			}
			currentKey = ak
		} else {
			sk, err := FromKeyRecord(&curr, p.encryptor)
			if err != nil {
				return err
			}
			oldKeys = append(oldKeys, *sk)
		}
	}

	if currentKey == nil {
		return fmt.Errorf("oidc: sortSigningKeys: there is no active key set")
	}

	if currentKey.privateKey == nil {
		return fmt.Errorf("oidc: sortSigningKeys: active key has no private key")
	}

	p.activeKey = *currentKey
	p.otherKeys = oldKeys

	return nil
}

func (p *Provider) initializeOIDC(ctx context.Context) error {
	sk, err := NewSigningKey(RSAKeySizeBits)
	if err != nil {
		return err
	}

	kr, err := sk.ToKeyRecord(p.encryptor)
	if err != nil {
		return err
	}

	err = p.storage.PutOIDCSigningKey(ctx, kr)
	if err != nil {
		return err
	}
	kr.ClearPrivateKey()

	log.Info().Msg("initialized OIDC key encryption key")

	p.activeKey = *sk

	return nil
}

func NewProvider(ctx context.Context, storage Storage, keyEncryptor *encryption.Encryptor, tokenKey [32]byte, v *viper.Viper) (*Provider, error) {
	idTokenLifetime := v.GetDuration(config.ConfigKeyIDTokenLifetime)
	if idTokenLifetime == 0 {
		idTokenLifetime = DefaultIDTokenLifetime
	}

	accessTokenLifetime := v.GetDuration(config.ConfigKeyAccessKeyLifetime)
	if accessTokenLifetime == 0 {
		accessTokenLifetime = DefaultAccessTokenLifetime
	}

	p := &Provider{
		storage:             storage,
		encryptor:           keyEncryptor,
		issuer:              strings.TrimSpace(v.GetString(config.ConfigKeyOIDCIssuer)),
		idTokenLifetime:     idTokenLifetime,
		accessTokenLifetime: accessTokenLifetime,
		authRequests:        newAuthRequestStore(),
		tokenStore:          newTokenStore(),
	}

	keys, err := storage.GetOIDCSigningKeys(ctx)
	if err != nil {
		return nil, fmt.Errorf("oidc: NewProvider: could not pull keys from database: %w", err)
	}

	if len(keys) == 0 {
		log.Info().Msg("no OIDC signing keys found, generating one")
		err = p.initializeOIDC(ctx)
		if err != nil {
			return nil, err
		}
	} else {
		err = p.sortSigningKeys(keys)
		if err != nil {
			return nil, err
		}
	}

	zp, err := newZitadelProvider(p, p.issuer, tokenKey, "some-key-id")
	if err != nil {
		return nil, err
	}
	p.zitadelProvider = zp

	return p, nil

}

func (p *Provider) Health(ctx context.Context) error {
	//TODO implement me
	panic("implement me")
}

func (p *Provider) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.zitadelProvider.ServeHTTP(w, r)
}

func (p *Provider) CompleteAuthRequest(id string, subject string, authTime time.Time, amr []string) error {
	return p.authRequests.complete(id, subject, authTime, amr)
}

func (p *Provider) DenyAuthRequest(w http.ResponseWriter, r *http.Request, req op.AuthRequest) {
	clearBrowserBinding(w, req.GetID())
	err := oidc.ErrAccessDenied().WithDescription("User is not authorized to access this application")
	ctx := op.ContextWithIssuer(r.Context(), p.issuer)
	op.AuthRequestError(w, r.WithContext(ctx), req, err, p.zitadelProvider)

	p.authRequests.delete(req.GetID())
}
