// Copyright © 2026 ardge-walkerlee
// SPDX-License-Identifier: Apache-2.0

package jwt

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"math/big"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/cryptosigner"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func ecdsaCurves() []struct {
	name  string
	curve elliptic.Curve
	alg   jose.SignatureAlgorithm
} {
	return []struct {
		name  string
		curve elliptic.Curve
		alg   jose.SignatureAlgorithm
	}{
		{name: "P-256", curve: elliptic.P256(), alg: jose.ES256},
		{name: "P-384", curve: elliptic.P384(), alg: jose.ES384},
		{name: "P-521", curve: elliptic.P521(), alg: jose.ES512},
	}
}

func signerFor(key interface{}) *DefaultSigner {
	return &DefaultSigner{GetPrivateKey: func(context.Context) (interface{}, error) { return key, nil }}
}

func TestDefaultSigner_ECDSAPrivateKey_PicksAlgorithmFromCurve(t *testing.T) {
	for _, tc := range ecdsaCurves() {
		t.Run(tc.name, func(t *testing.T) {
			key, err := ecdsa.GenerateKey(tc.curve, rand.Reader)
			require.NoError(t, err)
			s := signerFor(key)
			ctx := context.Background()

			token, sig, err := s.Generate(ctx, MapClaims{"sub": "ecdsa", "exp": time.Now().Add(time.Hour).Unix()}, &Headers{})
			require.NoError(t, err)
			require.NotEmpty(t, sig)

			validatedSig, err := s.Validate(ctx, token)
			require.NoError(t, err)
			assert.Equal(t, sig, validatedSig)

			decoded, err := s.Decode(ctx, token)
			require.NoError(t, err)
			assert.True(t, decoded.Valid())
			assert.Equal(t, tc.alg, decoded.Method)
			assert.Equal(t, string(tc.alg), decoded.Header["alg"])
			assert.Equal(t, "ecdsa", decoded.Claims["sub"])
		})
	}
}

func TestDefaultSigner_ECDSAPrivateKeyWithUnsupportedCurve_ReturnsError(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	require.NoError(t, err)

	token, sig, err := signerFor(key).Generate(context.Background(), MapClaims{"sub": "ecdsa"}, &Headers{})
	require.ErrorIs(t, err, ErrUnsupportedCurve)
	require.ErrorContains(t, err, "P-224")
	assert.Empty(t, token)
	assert.Empty(t, sig)
}

// nilParamsCurve is a custom curve whose Params returns nil.
type nilParamsCurve struct{ elliptic.Curve }

func (nilParamsCurve) Params() *elliptic.CurveParams { return nil }

func TestDefaultSigner_ECDSAPrivateKeyWithCurveWithoutParams_ReturnsError(t *testing.T) {
	key := &ecdsa.PrivateKey{
		PublicKey: ecdsa.PublicKey{Curve: nilParamsCurve{elliptic.P256()}, X: big.NewInt(1), Y: big.NewInt(1)},
		D:         big.NewInt(1),
	}

	var err error
	require.NotPanics(t, func() {
		_, _, err = signerFor(key).Generate(context.Background(), MapClaims{"sub": "ecdsa"}, &Headers{})
	})
	require.ErrorIs(t, err, ErrUnsupportedCurve)
	require.ErrorContains(t, err, "unknown curve")
}

// The OpaqueSigner and JSON Web Key paths already choose the algorithm themselves
// (Algs()[0] and the JWK's alg), so they must not be affected by the curve check.
func TestDefaultSigner_ECDSAOpaqueSignerAndJWK_KeepTheirAlgorithm(t *testing.T) {
	for _, tc := range ecdsaCurves() {
		key, err := ecdsa.GenerateKey(tc.curve, rand.Reader)
		require.NoError(t, err)

		for name, private := range map[string]interface{}{
			"OpaqueSigner": cryptosigner.Opaque(key),
			"*JSONWebKey":  &jose.JSONWebKey{Key: key, KeyID: "kid", Algorithm: string(tc.alg)},
			"JSONWebKey":   jose.JSONWebKey{Key: key, KeyID: "kid", Algorithm: string(tc.alg)},
		} {
			t.Run(tc.name+"/"+name, func(t *testing.T) {
				s := signerFor(private)
				ctx := context.Background()

				token, sig, err := s.Generate(ctx, MapClaims{"sub": "ecdsa", "exp": time.Now().Add(time.Hour).Unix()}, &Headers{})
				require.NoError(t, err)

				validatedSig, err := s.Validate(ctx, token)
				require.NoError(t, err)
				assert.Equal(t, sig, validatedSig)

				decoded, err := s.Decode(ctx, token)
				require.NoError(t, err)
				assert.Equal(t, tc.alg, decoded.Method)
			})
		}
	}
}
