// Copyright © 2026 Ory Corp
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
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/cryptosigner"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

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
