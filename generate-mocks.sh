#!/bin/bash

set -e

mockgen -copyright_file .mockgen-header.txt -package internal -destination internal/hash.go github.com/ardge-walkerlee/fosite Hasher
mockgen -copyright_file .mockgen-header.txt -package internal -destination internal/storage.go github.com/ardge-walkerlee/fosite Storage
mockgen -copyright_file .mockgen-header.txt -package internal -destination internal/transactional.go github.com/ardge-walkerlee/fosite/storage Transactional
mockgen -copyright_file .mockgen-header.txt -package internal -destination internal/oauth2_storage.go github.com/ardge-walkerlee/fosite/handler/oauth2 CoreStorage
mockgen -copyright_file .mockgen-header.txt -package internal -destination internal/oauth2_strategy.go github.com/ardge-walkerlee/fosite/handler/oauth2 CoreStrategy
mockgen -copyright_file .mockgen-header.txt -package internal -destination internal/authorize_code_storage.go github.com/ardge-walkerlee/fosite/handler/oauth2 AuthorizeCodeStorage
mockgen -copyright_file .mockgen-header.txt -package internal -destination internal/rfc8628_core_storage.go github.com/ardge-walkerlee/fosite/handler/rfc8628 RFC8628CoreStorage
mockgen -copyright_file .mockgen-header.txt -package internal -destination internal/oauth2_auth_jwt_storage.go github.com/ardge-walkerlee/fosite/handler/rfc7523 RFC7523KeyStorage
mockgen -copyright_file .mockgen-header.txt -package internal -destination internal/access_token_storage.go github.com/ardge-walkerlee/fosite/handler/oauth2 AccessTokenStorage
mockgen -copyright_file .mockgen-header.txt -package internal -destination internal/refresh_token_storage.go github.com/ardge-walkerlee/fosite/handler/oauth2 RefreshTokenStorage
mockgen -copyright_file .mockgen-header.txt -package internal -destination internal/oauth2_client_storage.go github.com/ardge-walkerlee/fosite/handler/oauth2 ClientCredentialsGrantStorage
mockgen -copyright_file .mockgen-header.txt -package internal -destination internal/oauth2_owner_storage.go github.com/ardge-walkerlee/fosite/handler/oauth2 ResourceOwnerPasswordCredentialsGrantStorage
mockgen -copyright_file .mockgen-header.txt -package internal -destination internal/oauth2_revoke_storage.go github.com/ardge-walkerlee/fosite/handler/oauth2 TokenRevocationStorage
mockgen -copyright_file .mockgen-header.txt -package internal -destination internal/openid_id_token_storage.go github.com/ardge-walkerlee/fosite/handler/openid OpenIDConnectRequestStorage
mockgen -copyright_file .mockgen-header.txt -package internal -destination internal/access_token_strategy.go github.com/ardge-walkerlee/fosite/handler/oauth2 AccessTokenStrategy
mockgen -copyright_file .mockgen-header.txt -package internal -destination internal/refresh_token_strategy.go github.com/ardge-walkerlee/fosite/handler/oauth2 RefreshTokenStrategy
mockgen -copyright_file .mockgen-header.txt -package internal -destination internal/authorize_code_strategy.go github.com/ardge-walkerlee/fosite/handler/oauth2 AuthorizeCodeStrategy
mockgen -copyright_file .mockgen-header.txt -package internal -destination internal/rfc8628_code_strategy.go github.com/ardge-walkerlee/fosite/handler/rfc8628 RFC8628CodeStrategy
mockgen -copyright_file .mockgen-header.txt -package internal -destination internal/device_code_rate_limit_strategy.go github.com/ardge-walkerlee/fosite/handler/rfc8628 DeviceRateLimitStrategy
mockgen -copyright_file .mockgen-header.txt -package internal -destination internal/id_token_strategy.go github.com/ardge-walkerlee/fosite/handler/openid OpenIDConnectTokenStrategy
mockgen -copyright_file .mockgen-header.txt -package internal -destination internal/pkce_storage_strategy.go github.com/ardge-walkerlee/fosite/handler/pkce PKCERequestStorage
mockgen -copyright_file .mockgen-header.txt -package internal -destination internal/authorize_handler.go github.com/ardge-walkerlee/fosite AuthorizeEndpointHandler
mockgen -copyright_file .mockgen-header.txt -package internal -destination internal/revoke_handler.go github.com/ardge-walkerlee/fosite RevocationHandler
mockgen -copyright_file .mockgen-header.txt -package internal -destination internal/token_handler.go github.com/ardge-walkerlee/fosite TokenEndpointHandler
mockgen -copyright_file .mockgen-header.txt -package internal -destination internal/pushed_authorize_handler.go github.com/ardge-walkerlee/fosite PushedAuthorizeEndpointHandler
mockgen -copyright_file .mockgen-header.txt -package internal -destination internal/rw.go net/http ResponseWriter
mockgen -copyright_file .mockgen-header.txt -package internal -destination internal/introspector.go github.com/ardge-walkerlee/fosite TokenIntrospector
mockgen -copyright_file .mockgen-header.txt -package internal -destination internal/client.go github.com/ardge-walkerlee/fosite Client
mockgen -copyright_file .mockgen-header.txt -package internal -destination internal/request.go github.com/ardge-walkerlee/fosite Requester
mockgen -copyright_file .mockgen-header.txt -package internal -destination internal/access_request.go github.com/ardge-walkerlee/fosite AccessRequester
mockgen -copyright_file .mockgen-header.txt -package internal -destination internal/access_response.go github.com/ardge-walkerlee/fosite AccessResponder
mockgen -copyright_file .mockgen-header.txt -package internal -destination internal/authorize_request.go github.com/ardge-walkerlee/fosite AuthorizeRequester
mockgen -copyright_file .mockgen-header.txt -package internal -destination internal/authorize_response.go github.com/ardge-walkerlee/fosite AuthorizeResponder

goimports -w internal/
