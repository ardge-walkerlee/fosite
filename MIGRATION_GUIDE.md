# Migration guide: `github.com/ory/fosite` v0.49.0 to `github.com/ardge-walkerlee/fosite` v0.50.0

This guide covers moving from the last upstream release,
[`github.com/ory/fosite` v0.49.0](https://github.com/ory/fosite/releases/tag/v0.49.0),
to [v0.50.0](https://github.com/ardge-walkerlee/fosite/releases/tag/v0.50.0) of
this fork. See the [README](README.md) for why the fork exists.

**The fork is based on ory/fosite master
[a5f0b09](https://github.com/ory/fosite/commit/a5f0b09bf31c17297b25637bb3fec2ff7a55b159)
(2025-07-03), not on the v0.49.0 tag.** Upstream merged changes after v0.49.0
that were never released, and some of them break builds. They are listed in
[Upstream changes after v0.49.0](#upstream-changes-after-v0490).

**Table of Contents**

- [Upstream changes after v0.49.0](#upstream-changes-after-v0490)
  - [RFC 8628 device authorization grant](#rfc-8628-device-authorization-grant)
  - [Other upstream changes](#other-upstream-changes)
- [Import path](#import-path)
- [Minimum Go version](#minimum-go-version)
- [go-jose v3 to v4](#go-jose-v3-to-v4)
  - [Compile-time changes](#compile-time-changes)
  - [Runtime-only changes](#runtime-only-changes)
  - [Check `t.Method` in your Keyfunc](#check-tmethod-in-your-keyfunc)
- [ristretto v2](#ristretto-v2)
- [Observability](#observability)

## Upstream changes after v0.49.0

`git log v0.49.0..a5f0b09` in ory/fosite lists the commits. Besides repository
template and CI updates, upstream merged the changes below. They were merged to
upstream master but never released, so you will first see them when you move from
v0.49.0 to this fork.

### RFC 8628 device authorization grant

[Implement RFC 8628 (#826)](https://github.com/ory/fosite/commit/2b393b6) adds
the OAuth 2.0 Device Authorization Grant. It changes exported interfaces, so
custom implementations stop compiling.

**`fosite.Configurator` gained provider interfaces.** A custom `Configurator` must
now also implement:

| Provider interface                  | Method(s)                                                                         |
| ----------------------------------- | --------------------------------------------------------------------------------- |
| `DeviceAndUserCodeLifespanProvider` | `GetDeviceAndUserCodeLifespan(ctx) time.Duration`                                 |
| `UserCodeProvider`                  | `GetUserCodeLength(ctx) int`, `GetUserCodeSymbols(ctx) []rune`                    |
| `DeviceProvider`                    | `GetDeviceVerificationURL(ctx) string`, `GetDeviceAuthTokenPollingInterval(ctx) time.Duration` |
| `DeviceEndpointHandlersProvider`    | `GetDeviceEndpointHandlers(ctx) fosite.DeviceEndpointHandlers`                    |

`*fosite.Config` implements all of them, so the simplest fix is to embed
`*fosite.Config` in your configurator, or to add the methods above.

**`fosite.OAuth2Provider` gained methods.** Custom implementations (and mocks)
must add `NewDeviceRequest`, `NewDeviceResponse` and `WriteDeviceResponse`.
`*fosite.Fosite` implements them.

**`WriteAccessError` takes a `Requester`.** Its parameter changed from
`AccessRequester` to `Requester`. Callers that pass an `AccessRequester` still
compile (it includes `Requester`), but a custom `OAuth2Provider` must change the
method signature.

**`compose` changed.**

- The `compose.CommonStrategy` struct now embeds `rfc8628.RFC8628CodeStrategy`.
  If you build a `CommonStrategy` yourself, set that field; it still compiles
  when left nil, but the device flow then panics with a nil pointer dereference.
  `compose.NewDeviceStrategy(config)` returns the default
  (`*rfc8628.DefaultDeviceStrategy`).
- `compose.HMACSHAStrategyConfigurator` now also requires
  `fosite.DeviceAndUserCodeLifespanProvider`, so a custom configurator passed to
  `compose.NewOAuth2HMACStrategy` needs `GetDeviceAndUserCodeLifespan`.
- `compose.ComposeAllEnabled` now also registers `RFC8628DeviceFactory`,
  `RFC8628DeviceAuthorizationTokenFactory` and `OpenIDConnectDeviceFactory`.
  The two RFC 8628 factories type-assert your storage to
  `rfc8628.RFC8628CoreStorage` (`CreateDeviceAuthSession`, `GetDeviceCodeSession`,
  `InvalidateDeviceCodeSession` plus the access and refresh token storage), and
  `OpenIDConnectDeviceFactory` to `openid.OpenIDConnectRequestStorage`, so a
  storage without those methods makes `ComposeAllEnabled` panic on startup. Implement the methods, or use
  `compose.Compose` with only the factories you need.
- `compose.Compose` appends a handler that implements `fosite.DeviceEndpointHandler`
  to `config.DeviceEndpointHandlers`.

**New exported identifiers:** `fosite.GrantTypeDeviceCode`,
`fosite.DeviceRequester`, `fosite.DeviceResponder`, `fosite.DeviceEndpointHandler`,
`fosite.DeviceEndpointHandlers`, the `fosite.UserCode` and `fosite.DeviceCode`
token types, the `handler/rfc8628` package, and the `compose` factories
`RFC8628DeviceFactory`, `RFC8628DeviceAuthorizationTokenFactory` and
`OpenIDConnectDeviceFactory`.

### Other upstream changes

- **ory/x v0.0.665 to v0.0.677
  ([#840](https://github.com/ory/fosite/commit/0e8a333)).** A dependency bump;
  this fork later moves to v0.0.729 (see [Observability](#observability)).
- **Proper locking of the memory store
  ([#856](https://github.com/ory/fosite/commit/35ebb05)).** `storage.MemoryStore`
  now takes the clients lock in `SetTokenLifespans`, takes the refresh tokens lock
  in `RevokeRefreshToken`, and no longer takes the device auth request ID lock in
  `InvalidateDeviceCodeSession`. No code changes are needed.
- **Smaller session JSON
  ([#859](https://github.com/ory/fosite/commit/a5f0b09)).** The `Username` and
  `Subject` fields of `openid.DefaultSession` now use `omitempty`, so empty values
  are left out of the JSON. This is backward compatible: sessions stored before
  the change still decode, and a missing field reads as an empty string.

## Import path

The module path changed from `github.com/ory/fosite` to
`github.com/ardge-walkerlee/fosite`. Types from the two modules are different
types, so every package that imports fosite, and every dependency that exposes
fosite types, must use the same module. A dependency that still imports
`github.com/ory/fosite` cannot share fosite values with your code.

1. Replace the imports, including sub-packages such as `compose`, `storage` and
   `handler/...`. This one-liner leaves `github.com/ory/fosite-example` alone:

   ```sh
   grep -rl --null --include='*.go' --exclude-dir=vendor 'github.com/ory/fosite' . \
     | xargs -0 sed -E -i.bak \
       's#"github.com/ory/fosite(/[^"]*)?"#"github.com/ardge-walkerlee/fosite\1"#g'
   find . -name vendor -prune -o -name '*.go.bak' -print0 | xargs -0 rm -f
   ```

   (`--null`/`-0` keep file names with spaces intact, and `sed -i.bak` works
   with both GNU and BSD `sed`.) Afterwards, grep for any remaining
   `github.com/ory/fosite` (for example in `go:generate` lines, docs and
   unquoted references), because the one-liner only rewrites quoted import paths
   in `.go` files. If you vendor your dependencies, run `go mod vendor` again.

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
- **RSA keys over 4096 bits in JWK JSON are rejected.** go-jose v4 limits the RSA
  modulus to `jose.MaxRSAModulusBits` (4096) when it unmarshals a JWK from JSON
  (and for `x5c` certificate chains); in-memory `*rsa.PublicKey` values are not
  checked. A larger key makes `json.Unmarshal` return `jose.ErrUnsupportedKeyType`,
  and one such key makes a whole JSON Web Key Set fail to parse, not only that
  key. This affects a client's `jwks_uri` (`JWKSFetcherStrategy.Resolve` returns
  an error), a client's `jwks` value, and JWKs that your
  `rfc7523.RFC7523KeyStorage` implementation deserializes. Either replace the
  oversized keys, or raise `jose.MaxRSAModulusBits` before any parsing occurs, as
  go-jose documents.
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
- Spans that end with an error are recorded by `otelx.End` from
  `github.com/ory/x`, which this release upgrades to v0.0.729 (v0.49.0 used
  v0.0.665). Compared with v0.0.665, the new span attributes are `error.message`,
  `error.type` and `error.stack` (the stack is only set when the error carries a
  stack trace). `error.reason` and `error.debug` were already set before.
  `error.stack` contains file paths and function names, so check what your trace
  backend stores and who can read it.
