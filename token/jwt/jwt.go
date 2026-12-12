// Copyright © 2025 Ory Corp
// SPDX-License-Identifier: Apache-2.0

// Package jwt is able to generate and validate json web tokens.
// Follows https://tools.ietf.org/html/draft-ietf-oauth-json-web-token-32

package jwt

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"strings"

	"github.com/go-jose/go-jose/v4"

	"github.com/ory/x/errorsx"

	"github.com/pkg/errors"
)

type Signer interface {
	Generate(ctx context.Context, claims MapClaims, header Mapper) (string, string, error)
	Validate(ctx context.Context, token string) (string, error)
	Hash(ctx context.Context, in []byte) ([]byte, error)
	Decode(ctx context.Context, token string) (*Token, error)
	GetSignature(ctx context.Context, token string) (string, error)
	GetSigningMethodLength(ctx context.Context) int
}

var SHA256HashSize = crypto.SHA256.Size()

type GetPrivateKeyFunc func(ctx context.Context) (interface{}, error)

// ErrInvalidOpaqueSignerPublicKey is returned when an OpaqueSigner returned by
// GetPrivateKey has a nil or malformed public key, so tokens can neither be signed
// nor verified.
var ErrInvalidOpaqueSignerPublicKey = errors.New("the OpaqueSigner has a nil or malformed public key")

// opaquePublicKey returns the public key of s, or ErrInvalidOpaqueSignerPublicKey.
func opaquePublicKey(s jose.OpaqueSigner) (interface{}, error) {
	public := s.Public()
	if public == nil || isInvalidPublicKey(public.Key) {
		return nil, errorsx.WithStack(ErrInvalidOpaqueSignerPublicKey)
	}
	return public.Key, nil
}

// isInvalidPublicKey reports whether key is nil, or a typed nil or structurally
// incomplete key that would make signature verification panic.
func isInvalidPublicKey(key interface{}) bool {
	switch k := key.(type) {
	case nil:
		return true
	case *rsa.PublicKey:
		return k == nil || k.N == nil || k.E == 0
	case *ecdsa.PublicKey:
		return k == nil || k.Curve == nil || k.X == nil || k.Y == nil
	case ed25519.PublicKey:
		return len(k) != ed25519.PublicKeySize
	}
	return false
}

// ErrInvalidPrivateKey is returned when GetPrivateKey returns a nil key, a typed nil
// key, a structurally incomplete key, or a JSON Web Key wrapping such a key.
var ErrInvalidPrivateKey = errors.New("GetPrivateKey returned a nil or malformed key")

// isInvalidKey reports whether key is nil, a typed nil key, or a structurally
// incomplete key that would make signing or verification panic, including a JSON Web
// Key wrapping such a key. The checks are cheap and structural on purpose: they do
// not call rsa.PrivateKey.Validate, which does expensive math on every token.
func isInvalidKey(key interface{}) bool {
	switch k := key.(type) {
	case nil:
		return true
	case *jose.JSONWebKey:
		return k == nil || isInvalidKey(k.Key)
	case jose.JSONWebKey:
		return isInvalidKey(k.Key)
	case *rsa.PrivateKey:
		return k == nil || k.N == nil || k.E == 0 || k.D == nil
	case *ecdsa.PrivateKey:
		return k == nil || k.Curve == nil || k.X == nil || k.Y == nil || k.D == nil
	case ed25519.PrivateKey:
		return len(k) != ed25519.PrivateKeySize
	}
	return false
}

// privateKey returns the key from GetPrivateKey, or ErrInvalidPrivateKey for a nil or malformed key.
func (j *DefaultSigner) privateKey(ctx context.Context) (interface{}, error) {
	key, err := j.GetPrivateKey(ctx)
	if err != nil {
		return nil, err
	}
	if isInvalidKey(key) {
		return nil, errorsx.WithStack(ErrInvalidPrivateKey)
	}
	return key, nil
}

// ErrUnsupportedCurve is returned when GetPrivateKey returns an *ecdsa.PrivateKey on a
// curve that has no JWS algorithm: only P-256, P-384 and P-521 do. It is not
// ErrInvalidPrivateKey because the key itself is well formed.
var ErrUnsupportedCurve = errors.New("the ECDSA private key uses an unsupported curve, expected P-256, P-384 or P-521")

// ecdsaAlgorithm returns the JWS algorithm for the curve of key, see
// https://datatracker.ietf.org/doc/html/rfc7518#section-3.4. The algorithm must match
// the curve because go-jose rejects a key whose size differs from the one the
// algorithm expects.
func ecdsaAlgorithm(key *ecdsa.PrivateKey) (jose.SignatureAlgorithm, error) {
	switch key.Curve {
	case elliptic.P256():
		return jose.ES256, nil
	case elliptic.P384():
		return jose.ES384, nil
	case elliptic.P521():
		return jose.ES512, nil
	}
	// A custom elliptic.Curve may return nil from Params, so do not assume a name.
	name := "unknown curve"
	if params := key.Curve.Params(); params != nil {
		name = params.Name
	}
	return "", errorsx.WithStack(errors.Wrap(ErrUnsupportedCurve, name))
}

// unwrapJSONWebKey returns the key inside a JSON Web Key, given as a value or a pointer.
func unwrapJSONWebKey(key interface{}) interface{} {
	switch k := key.(type) {
	case *jose.JSONWebKey:
		return k.Key
	case jose.JSONWebKey:
		return k.Key
	}
	return key
}

// DefaultSigner is responsible for generating and validating JWT challenges
type DefaultSigner struct {
	GetPrivateKey GetPrivateKeyFunc
}

// Generate generates a new authorize code or returns an error. set secret
func (j *DefaultSigner) Generate(ctx context.Context, claims MapClaims, header Mapper) (string, string, error) {
	key, err := j.privateKey(ctx)
	if err != nil {
		return "", "", err
	}

	switch t := key.(type) {
	case *jose.JSONWebKey:
		return generateToken(claims, header, jose.SignatureAlgorithm(t.Algorithm), t)
	case jose.JSONWebKey:
		return generateToken(claims, header, jose.SignatureAlgorithm(t.Algorithm), t)
	case *rsa.PrivateKey:
		return generateToken(claims, header, jose.RS256, t)
	case *ecdsa.PrivateKey:
		alg, err := ecdsaAlgorithm(t)
		if err != nil {
			return "", "", err
		}
		return generateToken(claims, header, alg, t)
	case ed25519.PrivateKey:
		return generateToken(claims, header, jose.EdDSA, t)
	case jose.OpaqueSigner:
		// Public() returns the public half of the opaque key, so match public key types.
		public, err := opaquePublicKey(t)
		if err != nil {
			return "", "", err
		}
		switch tt := public.(type) {
		case *rsa.PublicKey:
			alg := jose.RS256
			if len(t.Algs()) > 0 {
				alg = t.Algs()[0]
			}

			return generateToken(claims, header, alg, t)
		case *ecdsa.PublicKey:
			alg := jose.ES256
			if len(t.Algs()) > 0 {
				alg = t.Algs()[0]
			}

			return generateToken(claims, header, alg, t)
		case ed25519.PublicKey:
			return generateToken(claims, header, jose.EdDSA, t)
		default:
			return "", "", errors.Errorf("unsupported private / public key pairs: %T, %T", t, tt)
		}
	default:
		return "", "", errors.Errorf("unsupported private key type: %T", t)
	}
}

// Validate validates a token and returns its signature or an error if the token is not valid.
func (j *DefaultSigner) Validate(ctx context.Context, token string) (string, error) {
	key, err := j.privateKey(ctx)
	if err != nil {
		return "", err
	}

	switch t := unwrapJSONWebKey(key).(type) {
	case *rsa.PrivateKey:
		return validateToken(token, t.PublicKey)
	case *ecdsa.PrivateKey:
		return validateToken(token, t.PublicKey)
	case ed25519.PrivateKey:
		return validateToken(token, t.Public())
	case jose.OpaqueSigner:
		public, err := opaquePublicKey(t)
		if err != nil {
			return "", err
		}
		return validateToken(token, public)
	default:
		return "", errors.New("Unable to validate token. Invalid PrivateKey type")
	}
}

// Decode will decode a JWT token
func (j *DefaultSigner) Decode(ctx context.Context, token string) (*Token, error) {
	key, err := j.privateKey(ctx)
	if err != nil {
		return nil, err
	}

	switch t := unwrapJSONWebKey(key).(type) {
	case *rsa.PrivateKey:
		return decodeToken(token, t.PublicKey)
	case *ecdsa.PrivateKey:
		return decodeToken(token, t.PublicKey)
	case ed25519.PrivateKey:
		return decodeToken(token, t.Public())
	case jose.OpaqueSigner:
		public, err := opaquePublicKey(t)
		if err != nil {
			return nil, err
		}
		return decodeToken(token, public)
	default:
		return nil, errors.New("Unable to decode token. Invalid PrivateKey type")
	}
}

// GetSignature will return the signature of a token
func (j *DefaultSigner) GetSignature(ctx context.Context, token string) (string, error) {
	return getTokenSignature(token)
}

// Hash will return a given hash based on the byte input or an error upon fail
func (j *DefaultSigner) Hash(ctx context.Context, in []byte) ([]byte, error) {
	return hashSHA256(in)
}

// GetSigningMethodLength will return the length of the signing method
func (j *DefaultSigner) GetSigningMethodLength(ctx context.Context) int {
	return SHA256HashSize
}

func generateToken(claims MapClaims, header Mapper, signingMethod jose.SignatureAlgorithm, privateKey interface{}) (rawToken string, sig string, err error) {
	if header == nil || claims == nil {
		err = errors.New("either claims or header is nil")
		return
	}

	token := NewWithClaims(signingMethod, claims)
	token.Header = assign(token.Header, header.ToMap())

	rawToken, err = token.SignedString(privateKey)
	if err != nil {
		return
	}

	sig, err = getTokenSignature(rawToken)
	return
}

func decodeToken(token string, verificationKey interface{}) (*Token, error) {
	keyFunc := func(*Token) (interface{}, error) { return verificationKey, nil }
	return ParseWithClaims(token, MapClaims{}, keyFunc)
}

func validateToken(tokenStr string, verificationKey interface{}) (string, error) {
	_, err := decodeToken(tokenStr, verificationKey)
	if err != nil {
		return "", err
	}
	return getTokenSignature(tokenStr)
}

func getTokenSignature(token string) (string, error) {
	split := strings.Split(token, ".")
	if len(split) != 3 {
		return "", errors.New("header, body and signature must all be set")
	}
	return split[2], nil
}

func hashSHA256(in []byte) ([]byte, error) {
	hash := sha256.New()
	_, err := hash.Write(in)
	if err != nil {
		return []byte{}, errorsx.WithStack(err)
	}
	return hash.Sum([]byte{}), nil
}

func assign(a, b map[string]interface{}) map[string]interface{} {
	for k, w := range b {
		if _, ok := a[k]; ok {
			continue
		}
		a[k] = w
	}
	return a
}
