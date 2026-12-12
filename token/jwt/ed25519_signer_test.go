// Copyright © 2026 ardge-walkerlee
// SPDX-License-Identifier: Apache-2.0

package jwt

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDefaultSigner_Ed25519PrivateKey_GeneratesValidatesAndDecodes(t *testing.T) {
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	for name, key := range map[string]interface{}{
		"ed25519.PrivateKey": edKey,
		"*jose.JSONWebKey":   &jose.JSONWebKey{Key: edKey, Algorithm: string(jose.EdDSA)},
	} {
		t.Run(name, func(t *testing.T) {
			s := &DefaultSigner{GetPrivateKey: func(context.Context) (interface{}, error) { return key, nil }}
			ctx := context.Background()

			token, sig, err := s.Generate(ctx, MapClaims{"sub": "ed25519", "exp": time.Now().Add(time.Hour).Unix()}, &Headers{})
			require.NoError(t, err)

			validatedSig, err := s.Validate(ctx, token)
			require.NoError(t, err)
			assert.Equal(t, sig, validatedSig)

			decoded, err := s.Decode(ctx, token)
			require.NoError(t, err)
			assert.True(t, decoded.Valid())
			assert.Equal(t, jose.EdDSA, decoded.Method)
			assert.Equal(t, "ed25519", decoded.Claims["sub"])
		})
	}
}
