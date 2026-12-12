// Copyright © 2026 ardge-walkerlee
// SPDX-License-Identifier: Apache-2.0

package jwt

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"math/big"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDefaultSigner_JSONWebKeyValue_GeneratesValidatesAndDecodes(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	for _, tc := range []struct {
		name string
		key  jose.JSONWebKey
	}{
		{name: "RSA", key: jose.JSONWebKey{Key: rsaKey, Algorithm: string(jose.RS256)}},
		{name: "ECDSA", key: jose.JSONWebKey{Key: ecKey, Algorithm: string(jose.ES256)}},
		{name: "Ed25519", key: jose.JSONWebKey{Key: edKey, Algorithm: string(jose.EdDSA)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &DefaultSigner{GetPrivateKey: func(context.Context) (interface{}, error) { return tc.key, nil }}
			ctx := context.Background()

			token, sig, err := s.Generate(ctx, MapClaims{"sub": "jwk-value", "exp": time.Now().Add(time.Hour).Unix()}, &Headers{})
			require.NoError(t, err)

			validatedSig, err := s.Validate(ctx, token)
			require.NoError(t, err)
			assert.Equal(t, sig, validatedSig)

			decoded, err := s.Decode(ctx, token)
			require.NoError(t, err)
			assert.True(t, decoded.Valid())
			assert.Equal(t, "jwk-value", decoded.Claims["sub"])
		})
	}
}

func TestDefaultSigner_InvalidPrivateKey_ReturnsError(t *testing.T) {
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
		}}).Generate(context.Background(), MapClaims{"sub": "invalid-key"}, &Headers{})
		require.NoError(t, err)
		tokens[name] = token
	}

	one := big.NewInt(1)
	p256 := elliptic.P256()
	shortEd := ed25519.PrivateKey(make([]byte, 16))
	zeroEC := &ecdsa.PrivateKey{}
	zeroRSA := &rsa.PrivateKey{}
	noXEC := &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: p256, Y: one}, D: one}
	noNRSA := &rsa.PrivateKey{PublicKey: rsa.PublicKey{E: 65537}, D: one}

	for name, key := range map[string]interface{}{
		"untyped nil":                       nil,
		"nil *jose.JSONWebKey":              (*jose.JSONWebKey)(nil),
		"*jose.JSONWebKey with nil Key":     &jose.JSONWebKey{Algorithm: string(jose.RS256)},
		"jose.JSONWebKey with nil Key":      jose.JSONWebKey{Algorithm: string(jose.RS256)},
		"*jose.JSONWebKey with nil RSA key": &jose.JSONWebKey{Key: (*rsa.PrivateKey)(nil), Algorithm: string(jose.RS256)},
		"nil *rsa.PrivateKey":               (*rsa.PrivateKey)(nil),
		"nil *ecdsa.PrivateKey":             (*ecdsa.PrivateKey)(nil),
		"nil ed25519.PrivateKey":            ed25519.PrivateKey(nil),

		"short ed25519.PrivateKey":                  shortEd,
		"long ed25519.PrivateKey":                   ed25519.PrivateKey(make([]byte, 65)),
		"*jose.JSONWebKey with short ed25519 key":   &jose.JSONWebKey{Key: shortEd, Algorithm: string(jose.EdDSA)},
		"jose.JSONWebKey with short ed25519 key":    jose.JSONWebKey{Key: shortEd, Algorithm: string(jose.EdDSA)},
		"*jose.JSONWebKey wrapping a *JSONWebKey":   &jose.JSONWebKey{Key: &jose.JSONWebKey{Key: shortEd}},
		"zero ecdsa.PrivateKey":                     zeroEC,
		"ecdsa.PrivateKey with only a curve":        &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: p256}},
		"ecdsa.PrivateKey without a curve":          &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{X: one, Y: one}, D: one},
		"ecdsa.PrivateKey without X":                noXEC,
		"ecdsa.PrivateKey without Y":                &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: p256, X: one}, D: one},
		"ecdsa.PrivateKey without D":                &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: p256, X: one, Y: one}},
		"*jose.JSONWebKey with zero ecdsa key":      &jose.JSONWebKey{Key: zeroEC, Algorithm: string(jose.ES256)},
		"jose.JSONWebKey with zero ecdsa key":       jose.JSONWebKey{Key: zeroEC, Algorithm: string(jose.ES256)},
		"*jose.JSONWebKey with ecdsa key without X": &jose.JSONWebKey{Key: noXEC, Algorithm: string(jose.ES256)},
		"zero rsa.PrivateKey":                       zeroRSA,
		"rsa.PrivateKey without N":                  noNRSA,
		"rsa.PrivateKey without E":                  &rsa.PrivateKey{PublicKey: rsa.PublicKey{N: rsaKey.N}, D: rsaKey.D},
		"rsa.PrivateKey without D":                  &rsa.PrivateKey{PublicKey: rsaKey.PublicKey},
		"*jose.JSONWebKey with zero rsa key":        &jose.JSONWebKey{Key: zeroRSA, Algorithm: string(jose.RS256)},
		"jose.JSONWebKey with zero rsa key":         jose.JSONWebKey{Key: zeroRSA, Algorithm: string(jose.RS256)},
		"*jose.JSONWebKey with rsa key without N":   &jose.JSONWebKey{Key: noNRSA, Algorithm: string(jose.RS256)},
	} {
		t.Run(name, func(t *testing.T) {
			s := &DefaultSigner{GetPrivateKey: func(context.Context) (interface{}, error) { return key, nil }}
			ctx := context.Background()

			_, _, err := s.Generate(ctx, MapClaims{"sub": "invalid-key"}, &Headers{})
			require.ErrorIs(t, err, ErrInvalidPrivateKey)

			for alg, token := range tokens {
				_, err = s.Validate(ctx, token)
				require.ErrorIs(t, err, ErrInvalidPrivateKey, alg)

				_, err = s.Decode(ctx, token)
				require.ErrorIs(t, err, ErrInvalidPrivateKey, alg)
			}
		})
	}
}
