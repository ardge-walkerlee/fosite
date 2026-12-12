// Copyright © 2026 ardge-walkerlee
// SPDX-License-Identifier: Apache-2.0

package jwt

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/cryptosigner"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// noPublicKeySigner is an OpaqueSigner whose Public() returns public.
type noPublicKeySigner struct{ public *jose.JSONWebKey }

func (s noPublicKeySigner) Public() *jose.JSONWebKey { return s.public }
func (s noPublicKeySigner) Algs() []jose.SignatureAlgorithm {
	return []jose.SignatureAlgorithm{jose.RS256}
}
func (s noPublicKeySigner) SignPayload([]byte, jose.SignatureAlgorithm) ([]byte, error) {
	return nil, errors.New("not implemented")
}

func TestDefaultSigner_OpaqueSignerWithInvalidPublicKey_ReturnsError(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	tokens := map[string]string{}
	for name, key := range map[string]interface{}{"RS256": rsaKey, "ES256": ecKey, "EdDSA": edKey} {
		token, _, err := (&DefaultSigner{GetPrivateKey: func(context.Context) (interface{}, error) {
			return key, nil
		}}).Generate(context.Background(), MapClaims{"sub": "opaque"}, &Headers{})
		require.NoError(t, err)
		tokens[name] = token
	}

	one := big.NewInt(1)
	for name, public := range map[string]*jose.JSONWebKey{
		"nil Public()":                    nil,
		"nil Public().Key":                {},
		"short ed25519.PublicKey":         {Key: ed25519.PublicKey(make([]byte, 16))},
		"long ed25519.PublicKey":          {Key: ed25519.PublicKey(make([]byte, 33))},
		"nil ed25519.PublicKey":           {Key: ed25519.PublicKey(nil)},
		"nil *rsa.PublicKey":              {Key: (*rsa.PublicKey)(nil)},
		"rsa.PublicKey without N":         {Key: &rsa.PublicKey{E: 65537}},
		"rsa.PublicKey without E":         {Key: &rsa.PublicKey{N: rsaKey.N}},
		"nil *ecdsa.PublicKey":            {Key: (*ecdsa.PublicKey)(nil)},
		"ecdsa.PublicKey without a curve": {Key: &ecdsa.PublicKey{X: one, Y: one}},
		"ecdsa.PublicKey without X":       {Key: &ecdsa.PublicKey{Curve: elliptic.P256(), Y: one}},
		"ecdsa.PublicKey without Y":       {Key: &ecdsa.PublicKey{Curve: elliptic.P256(), X: one}},
	} {
		t.Run(name, func(t *testing.T) {
			s := &DefaultSigner{GetPrivateKey: func(context.Context) (interface{}, error) {
				return noPublicKeySigner{public: public}, nil
			}}
			ctx := context.Background()

			_, _, err := s.Generate(ctx, MapClaims{"sub": "opaque"}, &Headers{})
			require.ErrorIs(t, err, ErrInvalidOpaqueSignerPublicKey)

			for alg, token := range tokens {
				_, err = s.Validate(ctx, token)
				require.ErrorIs(t, err, ErrInvalidOpaqueSignerPublicKey, alg)

				_, err = s.Decode(ctx, token)
				require.ErrorIs(t, err, ErrInvalidOpaqueSignerPublicKey, alg)
			}
		})
	}
}

func TestDefaultSigner_OpaqueSigner_GeneratesValidatesAndDecodes(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	for _, tc := range []struct {
		name   string
		signer crypto.Signer
		alg    jose.SignatureAlgorithm
	}{
		{name: "RSA", signer: rsaKey, alg: jose.RS256},
		{name: "ECDSA", signer: ecKey, alg: jose.ES256},
		{name: "Ed25519", signer: edKey, alg: jose.EdDSA},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &DefaultSigner{GetPrivateKey: func(context.Context) (interface{}, error) {
				return cryptosigner.Opaque(tc.signer), nil
			}}
			ctx := context.Background()

			token, sig, err := s.Generate(ctx, MapClaims{"sub": "opaque", "exp": time.Now().Add(time.Hour).Unix()}, &Headers{})
			require.NoError(t, err)
			require.NotEmpty(t, sig)

			validatedSig, err := s.Validate(ctx, token)
			require.NoError(t, err)
			assert.Equal(t, sig, validatedSig)

			decoded, err := s.Decode(ctx, token)
			require.NoError(t, err)
			assert.True(t, decoded.Valid())
			assert.Equal(t, tc.alg, decoded.Method)
			assert.Equal(t, "opaque", decoded.Claims["sub"])
		})
	}
}
