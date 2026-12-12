// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package jwt

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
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

func TestDefaultSigner_NilPrivateKey_ReturnsError(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	token, _, err := (&DefaultSigner{GetPrivateKey: func(context.Context) (interface{}, error) {
		return rsaKey, nil
	}}).Generate(context.Background(), MapClaims{"sub": "nil-key"}, &Headers{})
	require.NoError(t, err)

	for name, key := range map[string]interface{}{
		"untyped nil":                       nil,
		"nil *jose.JSONWebKey":              (*jose.JSONWebKey)(nil),
		"*jose.JSONWebKey with nil Key":     &jose.JSONWebKey{Algorithm: string(jose.RS256)},
		"jose.JSONWebKey with nil Key":      jose.JSONWebKey{Algorithm: string(jose.RS256)},
		"*jose.JSONWebKey with nil RSA key": &jose.JSONWebKey{Key: (*rsa.PrivateKey)(nil), Algorithm: string(jose.RS256)},
		"nil *rsa.PrivateKey":               (*rsa.PrivateKey)(nil),
		"nil *ecdsa.PrivateKey":             (*ecdsa.PrivateKey)(nil),
		"nil ed25519.PrivateKey":            ed25519.PrivateKey(nil),
	} {
		t.Run(name, func(t *testing.T) {
			s := &DefaultSigner{GetPrivateKey: func(context.Context) (interface{}, error) { return key, nil }}
			ctx := context.Background()

			_, _, err := s.Generate(ctx, MapClaims{"sub": "nil-key"}, &Headers{})
			require.ErrorIs(t, err, ErrNilPrivateKey)

			_, err = s.Validate(ctx, token)
			require.ErrorIs(t, err, ErrNilPrivateKey)

			_, err = s.Decode(ctx, token)
			require.ErrorIs(t, err, ErrNilPrivateKey)
		})
	}
}
