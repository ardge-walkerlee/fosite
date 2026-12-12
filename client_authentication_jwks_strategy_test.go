// Copyright © 2025 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package fosite

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dgraph-io/ristretto/v2"
	"github.com/hashicorp/go-retryablehttp"
	"github.com/pkg/errors"

	"github.com/ardge-walkerlee/fosite/internal/gen"

	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func initServerWithKey(t *testing.T) *httptest.Server {
	var set *jose.JSONWebKeySet
	var h http.HandlerFunc = func(w http.ResponseWriter, r *http.Request) {
		require.NoError(t, json.NewEncoder(w).Encode(set))
	}
	ts := httptest.NewServer(h)

	set = &jose.JSONWebKeySet{
		Keys: []jose.JSONWebKey{
			{
				KeyID: "bar",
				Use:   "sig",
				Key:   &gen.MustRSAKey().PublicKey,
			},
		},
	}

	t.Cleanup(ts.Close)
	return ts
}

var errRoundTrip = errors.New("roundtrip error")

type failingTripper struct{}

func (r *failingTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errRoundTrip
}

func TestDefaultJWKSFetcherStrategy(t *testing.T) {
	ctx := context.Background()
	var h http.HandlerFunc

	s := NewDefaultJWKSFetcherStrategy()
	t.Run("case=fetching", func(t *testing.T) {
		var set *jose.JSONWebKeySet
		h = func(w http.ResponseWriter, r *http.Request) {
			assert.NoError(t, json.NewEncoder(w).Encode(set))
		}
		ts := httptest.NewServer(h)
		defer ts.Close()

		set = &jose.JSONWebKeySet{
			Keys: []jose.JSONWebKey{
				{
					KeyID: "foo",
					Use:   "sig",
					Key:   &gen.MustRSAKey().PublicKey,
				},
			},
		}

		keys, err := s.Resolve(ctx, ts.URL, false)
		require.NoError(t, err)
		assert.True(t, len(keys.Key("foo")) == 1)
		// ristretto applies writes asynchronously; wait so the next Resolve hits the cache.
		s.(*DefaultJWKSFetcherStrategy).WaitForCache()

		set = &jose.JSONWebKeySet{
			Keys: []jose.JSONWebKey{
				{
					KeyID: "bar",
					Use:   "sig",
					Key:   &gen.MustRSAKey().PublicKey,
				},
			},
		}

		keys, err = s.Resolve(ctx, ts.URL, false)
		require.NoError(t, err)
		assert.Len(t, keys.Keys, 1, "%+v", keys)
		assert.True(t, len(keys.Key("foo")) == 1)
		assert.True(t, len(keys.Key("bar")) == 0)

		keys, err = s.Resolve(ctx, ts.URL, true)
		require.NoError(t, err)
		assert.True(t, len(keys.Key("foo")) == 0)
		assert.True(t, len(keys.Key("bar")) == 1)
	})

	t.Run("JWKSFetcherWithCache", func(t *testing.T) {
		ts := initServerWithKey(t)

		cache, _ := ristretto.NewCache(&ristretto.Config[string, *jose.JSONWebKeySet]{NumCounters: 10 * 1000, MaxCost: 1000, BufferItems: 64})
		location := ts.URL
		expected := &jose.JSONWebKeySet{}
		require.True(t, cache.Set(defaultJWKSFetcherStrategyCachePrefix+location, expected, 1))
		cache.Wait()

		s := NewDefaultJWKSFetcherStrategy(JWKSFetcherWithCache(cache))
		actual, err := s.Resolve(ctx, location, false)
		require.NoError(t, err)
		assert.Equal(t, expected, actual)
	})

	t.Run("JWKSFetcherWithTTL", func(t *testing.T) {
		ts := initServerWithKey(t)

		s := NewDefaultJWKSFetcherStrategy(JKWKSFetcherWithDefaultTTL(time.Nanosecond))
		_, err := s.Resolve(ctx, ts.URL, false)
		require.NoError(t, err)
		s.(*DefaultJWKSFetcherStrategy).cache.Wait()

		_, ok := s.(*DefaultJWKSFetcherStrategy).cache.Get(defaultJWKSFetcherStrategyCachePrefix + ts.URL)
		assert.Falsef(t, ok, "expected cache to be empty")
	})

	t.Run("JWKSFetcherWithHTTPClient", func(t *testing.T) {
		rt := retryablehttp.NewClient()
		rt.RetryMax = 0
		rt.HTTPClient = &http.Client{Transport: new(failingTripper)}
		s := NewDefaultJWKSFetcherStrategy(JWKSFetcherWithHTTPClient(rt))
		_, err := s.Resolve(ctx, "https://google.com", false)
		require.ErrorIs(t, err, errRoundTrip)
	})

	t.Run("JWKSFetcherWithHTTPClientSource", func(t *testing.T) {
		rt := retryablehttp.NewClient()
		rt.RetryMax = 0
		rt.HTTPClient = &http.Client{Transport: new(failingTripper)}
		s := NewDefaultJWKSFetcherStrategy(
			JWKSFetcherWithHTTPClient(retryablehttp.NewClient()),
			JWKSFetcherWithHTTPClientSource(func(ctx context.Context) *retryablehttp.Client {
				return rt
			}))
		_, err := s.Resolve(ctx, "https://www.google.com", false)
		require.ErrorIs(t, err, errRoundTrip)
	})

	t.Run("case=error_network", func(t *testing.T) {
		s := NewDefaultJWKSFetcherStrategy()
		h = func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(400)
		}
		ts := httptest.NewServer(h)
		defer ts.Close()

		_, err := s.Resolve(context.Background(), ts.URL, true)
		require.Error(t, err)

		_, err = s.Resolve(context.Background(), "$%/19", true)
		require.Error(t, err)
	})

	t.Run("case=error_encoding", func(t *testing.T) {
		s := NewDefaultJWKSFetcherStrategy()
		h = func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte("[]"))
		}
		ts := httptest.NewServer(h)
		defer ts.Close()

		_, err := s.Resolve(context.Background(), ts.URL, true)
		require.Error(t, err)
	})

	t.Run("case=oversized_rsa_key_fails_whole_set", func(t *testing.T) {
		// go-jose limits RSA moduli to MaxRSAModulusBits (4096); one key above it fails the whole set.
		n := new(big.Int).Lsh(big.NewInt(1), 4096) // 4097 bits
		n.Add(n, big.NewInt(1))
		body, err := json.Marshal(map[string]interface{}{"keys": []interface{}{
			map[string]string{"kty": "oct", "k": "AQAB", "kid": "valid"},
			map[string]string{"kty": "RSA", "kid": "oversized", "e": "AQAB", "n": base64.RawURLEncoding.EncodeToString(n.Bytes())},
		}})
		require.NoError(t, err)

		var set jose.JSONWebKeySet
		require.ErrorIs(t, json.Unmarshal(body, &set), jose.ErrUnsupportedKeyType)

		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(body)
		}))
		defer ts.Close()

		s := NewDefaultJWKSFetcherStrategy()
		keys, err := s.Resolve(ctx, ts.URL, true)
		require.ErrorIs(t, err, ErrServerError)
		require.ErrorIs(t, err, jose.ErrUnsupportedKeyType)
		assert.Nil(t, keys)
		assert.Contains(t, ErrorToRFC6749Error(err).HintField, "Unable to decode JSON Web Keys")

		// A failed decode must not be cached.
		s.(*DefaultJWKSFetcherStrategy).WaitForCache()
		_, ok := s.(*DefaultJWKSFetcherStrategy).cache.Get(defaultJWKSFetcherStrategyCachePrefix + ts.URL)
		assert.False(t, ok)
	})

	t.Run("case=cache_ttl", func(t *testing.T) {
		var requests atomic.Int32
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			assert.NoError(t, json.NewEncoder(w).Encode(&jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
				{KeyID: "foo", Use: "sig", Key: &gen.MustRSAKey().PublicKey},
			}}))
		}))
		defer ts.Close()

		s := NewDefaultJWKSFetcherStrategy(JKWKSFetcherWithDefaultTTL(time.Hour)).(*DefaultJWKSFetcherStrategy)

		first, err := s.Resolve(ctx, ts.URL, false)
		require.NoError(t, err)
		s.WaitForCache()
		assert.EqualValues(t, 1, requests.Load())

		// Within the TTL the cached set is returned without another request.
		cached, err := s.Resolve(ctx, ts.URL, false)
		require.NoError(t, err)
		assert.Same(t, first, cached)
		assert.EqualValues(t, 1, requests.Load())

		// ignoreCache refetches.
		refetched, err := s.Resolve(ctx, ts.URL, true)
		require.NoError(t, err)
		assert.NotSame(t, first, refetched)
		assert.EqualValues(t, 2, requests.Load())
		s.WaitForCache()

		// After the TTL the entry expires and is refetched.
		short := NewDefaultJWKSFetcherStrategy(JKWKSFetcherWithDefaultTTL(50 * time.Millisecond)).(*DefaultJWKSFetcherStrategy)
		requests.Store(0)
		_, err = short.Resolve(ctx, ts.URL, false)
		require.NoError(t, err)
		short.WaitForCache()
		require.Eventually(t, func() bool {
			_, err := short.Resolve(ctx, ts.URL, false)
			return err == nil && requests.Load() >= 2
		}, 5*time.Second, 25*time.Millisecond)
	})
}
