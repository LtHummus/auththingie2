package oidcprovider

import (
	"context"
	"fmt"

	"github.com/rs/zerolog/log"
	"github.com/spf13/viper"

	"github.com/lthummus/auththingie2/internal/db"
	"github.com/lthummus/auththingie2/internal/encryption"
)

const (
	RSAKeySizeBits = 3072
)

type Provider struct {
	db        db.DB
	encryptor *encryption.Encryptor
	keys      []SigningKey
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

	err = p.db.PutOIDCSigningKey(ctx, kr)
	if err != nil {
		return err
	}
	kr.ClearPrivateKey()

	log.Info().Msg("initialized OIDC key encryption key")

	p.keys = append(p.keys, *sk)

	return nil
}

func NewProvider(ctx context.Context, db db.DB, encryptor *encryption.Encryptor, v *viper.Viper) (*Provider, error) {
	p := &Provider{
		db:        db,
		encryptor: encryptor,
	}

	keys, err := db.GetOIDCSigningKeys(ctx)
	if err != nil {
		return nil, fmt.Errorf("oidcprovider: NewProvider: could not pull keys from database: %w", err)
	}

	if len(keys) == 0 {
		log.Info().Msg("no OIDC signing keys found, generating one")
		err = p.initializeOIDC(ctx)
		if err != nil {
			return nil, err
		}
	} else {
		for _, curr := range keys {
			sk, err := FromKeyRecord(&curr, encryptor)
			if err != nil {
				return nil, fmt.Errorf("oidcprovider: could not decrypt private key: %w", err)
			}
			p.keys = append(p.keys, *sk)
		}
	}

	return p, nil

}
