# Migration guide: `github.com/ory/fosite` v0.49.0 to `github.com/ardge-walkerlee/fosite` v0.50.0

This guide covers moving from the last upstream release,
[`github.com/ory/fosite` v0.49.0](https://github.com/ory/fosite/releases/tag/v0.49.0),
to [v0.50.0](https://github.com/ardge-walkerlee/fosite/releases/tag/v0.50.0) of
this fork. See the [README](README.md) for why the fork exists.

**Table of Contents**

- [Import path](#import-path)
- [Minimum Go version](#minimum-go-version)
- [go-jose v3 to v4](#go-jose-v3-to-v4)
  - [Compile-time changes](#compile-time-changes)
  - [Runtime-only changes](#runtime-only-changes)
  - [Check `t.Method` in your Keyfunc](#check-tmethod-in-your-keyfunc)
- [ristretto v2](#ristretto-v2)
- [Observability](#observability)

## Import path

The module path changed from `github.com/ory/fosite` to
`github.com/ardge-walkerlee/fosite`. Types from the two modules are different
types, so every package that imports fosite, and every dependency that exposes
fosite types, must use the same module. A dependency that still imports
`github.com/ory/fosite` cannot share fosite values with your code.

1. Replace the imports, including sub-packages such as `compose`, `storage` and
   `handler/...`. This one-liner leaves `github.com/ory/fosite-example` alone:

   ```sh
   grep -rl --include='*.go' 'github.com/ory/fosite' . | xargs sed -E -i.bak \
     's#"github.com/ory/fosite(/[^"]*)?"#"github.com/ardge-walkerlee/fosite\1"#g'
   find . -name '*.go.bak' -delete
   ```

   (`sed -i.bak` works with both GNU and BSD `sed`.)

2. Remove the old requirement and add the new one:

   ```sh
   go mod edit -droprequire github.com/ory/fosite
   go get github.com/ardge-walkerlee/fosite@v0.50.0
   go mod tidy
   ```

## Minimum Go version

v0.50.0 requires Go 1.26 or newer (`go 1.26.0` in [go.mod](go.mod)). CI tests
the current and the previous Go release.

## go-jose v3 to v4

fosite now uses `github.com/go-jose/go-jose/v4` instead of
`github.com/go-jose/go-jose/v3`. The two major versions are different packages
with different types. Update your own go-jose imports to v4 as well.

### Compile-time changes

These exported APIs use go-jose types, so code that implements or calls them
stops compiling until you switch to the v4 types:

- `OpenIDConnectClient.GetJSONWebKeys` returns a v4 `*jose.JSONWebKeySet`, and
  `DefaultOpenIDConnectClient.JSONWebKeys` is a v4 `*jose.JSONWebKeySet`.
- `rfc7523.RFC7523KeyStorage`: `GetPublicKey` returns a v4 `*jose.JSONWebKey`
  and `GetPublicKeys` returns a v4 `*jose.JSONWebKeySet`.
- `JWKSFetcherStrategy.Resolve` returns a v4 `*jose.JSONWebKeySet`.
- `token/jwt` signing methods are v4 `jose.SignatureAlgorithm` values, for
  example the argument of `jwt.NewWithClaims` and the `Method` field of
  `jwt.Token`.

### Runtime-only changes

The compiler does not catch these, so review the places that pass keys through
`interface{}`:

- **v3 values passed through `interface{}` fail at runtime.** The key returned by
  `jwt.GetPrivateKeyFunc` (used by `jwt.DefaultSigner`), the value returned by a
  `jwt.Keyfunc`, and the argument of `jwt.Token.SignedString` are all
  `interface{}`. A go-jose v3 value there (for example a v3 `jose.JSONWebKey`)
  still compiles, but it is a different type than the one v4 expects and is
  rejected: signing fails with an unsupported key type error, and a `Keyfunc`
  result gives a `ValidationError` for an invalid signature.
- **Raw `[]byte` and `ed25519.PublicKey` keys now verify.** v0.50.0 passes a
  `[]byte` key (or `*[]byte`) to go-jose as is, which enables HS\* verification,
  and an `ed25519.PublicKey` (or a pointer to it) enables EdDSA. go-jose picks
  the algorithm family from the key type, while the `alg` header is chosen by
  the sender of the token. A `Keyfunc` must therefore check `t.Method`; see
  [below](#check-tmethod-in-your-keyfunc).
- **RSA keys over 4096 bits are rejected.** go-jose v4 limits the RSA modulus to
  `jose.MaxRSAModulusBits` (4096) and returns `jose.ErrUnsupportedKeyType` for a
  larger key. One such key makes a whole JSON Web Key Set fail to parse, not only
  that key. This affects a client's `jwks_uri` (`JWKSFetcherStrategy.Resolve`
  returns an error), a client's `jwks` value, and the key sets your
  `rfc7523.RFC7523KeyStorage` returns or stores. Replace oversized keys before
  upgrading.
- **Only compact JWS is accepted.** `jwt.ParseWithClaims` and the RFC 7523
  assertion parsing reject the JSON serialization of a JWS (flattened or
  general) as malformed.
- **RFC 7523 rejects `alg: none`.** A JWT bearer assertion with `"alg":"none"`
  fails with `invalid_grant`, and no key lookup is made. HS\*, RS\*, PS\*, ES\*
  and EdDSA are accepted.

### Check `t.Method` in your Keyfunc

A `Keyfunc` receives an unverified token, so `t.Method` comes from the
sender-controlled `alg` header. Typed public keys (`*rsa.PublicKey`,
`*ecdsa.PublicKey`) are safe to return as is. A raw `[]byte` key enables HS\*
verification, so only return one after checking that `t.Method` is the HS\*
algorithm you expect; otherwise an attacker can sign a token with HS256 using
the bytes of your public key (for example its PEM text) as the secret, and a
`Keyfunc` that returns those bytes accepts it.

Unsafe, with no check on the algorithm (with v0.50.0 this accepts any HS\*
token signed with `secret`, and the same pattern with public key bytes is open
to algorithm confusion):

```go
token, err := jwt.Parse(raw, func(t *jwt.Token) (interface{}, error) {
	return secret, nil // secret is a []byte
})
```

Safe, for an HMAC secret:

```go
import (
	"fmt"

	"github.com/go-jose/go-jose/v4"

	"github.com/ardge-walkerlee/fosite/token/jwt"
)

token, err := jwt.Parse(raw, func(t *jwt.Token) (interface{}, error) {
	if t.Method != jose.HS256 {
		return nil, fmt.Errorf("unexpected signing method %q", t.Method)
	}
	return secret, nil
})
```

Safe, for an RSA public key (a typed public key cannot be used for HS\*, but
checking the method still gives a clear error):

```go
token, err := jwt.Parse(raw, func(t *jwt.Token) (interface{}, error) {
	if t.Method != jose.RS256 {
		return nil, fmt.Errorf("unexpected signing method %q", t.Method)
	}
	return publicKey, nil // *rsa.PublicKey
})
```

## ristretto v2

`JWKSFetcherWithCache` takes a ristretto v2 cache, keyed by string and holding a
`*jose.JSONWebKeySet`:

```go
// Before (v0.49.0)
import "github.com/dgraph-io/ristretto"

// After (v0.50.0)
import "github.com/dgraph-io/ristretto/v2"
```

```go
cache, err := ristretto.NewCache(&ristretto.Config[string, *jose.JSONWebKeySet]{
	NumCounters: 10 * 1000,
	MaxCost:     1000,
	BufferItems: 64,
})
if err != nil {
	// handle the error
}

strategy := fosite.NewDefaultJWKSFetcherStrategy(fosite.JWKSFetcherWithCache(cache))
```

The generic `Cache` and `Config` API is the same as in ristretto v1.0.0; only the
import path changes.

## Observability

- The OpenTelemetry tracer scope name is now `github.com/ardge-walkerlee/fosite`
  (it was `github.com/ory/fosite`). Update dashboards, sampling rules and span
  processors that filter on the instrumentation scope name.
- Spans that end with an error carry `error.message` and `error.type`
  attributes, plus `error.stack`, `error.reason` and `error.debug` when the error
  provides a stack trace, a reason or debug text. They are recorded by
  `otelx.End` from `github.com/ory/x` v0.0.729, which this release depends on.
  Debug text can contain internal details, so check what your trace backend
  stores.
