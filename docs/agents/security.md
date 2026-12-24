---
description: Where the Gateway's access checks sit, how keys and secrets are handled, and which changes need a security reviewer. Read before touching authentication or access middleware, the control API, keys, certificates, secrets in settings or API definitions, or what the Gateway logs.
paths: ["gateway/mw_auth_*.go", "gateway/mw_jwt*.go", "gateway/mw_basic_auth.go", "gateway/mw_oauth*.go", "gateway/mw_openid.go", "gateway/mw_external_oauth.go", "gateway/mw_certificate_check.go", "gateway/mw_ip_*.go", "gateway/mw_access_rights.go", "gateway/mw_granular_access*.go", "gateway/auth_manager.go", "gateway/oauth_manager.go", "gateway/server.go", "gateway/api.go", "gateway/cert.go", "gateway/log_helpers.go", "gateway/api_definition.go", "certs/**", "internal/crypto/**", "rpc/**", "config/**"]
---

# Security

The code is public; these are the rules for changing it. Report a weakness you find by email to security@tyk.io, as Tyk's [responsible disclosure policy](https://tyk.io/responsible-disclosure/) describes, never in an issue, a pull request, a commit or these files.

## Where the checks are

| Surface | Check |
|---|---|
| Proxied requests | The middleware chain `processSpec` builds in `gateway/api_loader.go`: IP and certificate checks, then authentication, then access rights, limits and quotas ([internals.md](internals.md#how-a-request-is-served)) |
| Authentication | One middleware per method: `mw_auth_key.go`, `mw_jwt.go`, `mw_basic_auth.go`, `mw_oauth2_key_exists.go`, `mw_openid.go`, `mw_external_oauth.go`, coprocess and Go plugin auth. `mw_auth_or_wrapper.go` combines several on one API |
| Access | `mw_access_rights.go` (APIs and versions), `mw_granular_access.go` (paths and methods), with the session merged from its policies in `internal/policy/apply.go` |
| Control API (`/tyk/`) | `checkIsAPIOwner` in `gateway/server.go` compares `X-Tyk-Authorization` with `secret` in constant time; `controlAPICheckClientCertificate` adds mutual TLS when `security.control_api_use_mutual_tls` is on |
| `/config`, `/env` | Served only with `enable_config_inspection` and a `secret`, behind the same `checkIsAPIOwner` |
| Data plane login to MDCB | `rpc/rpc_client.go`, with `slave_options.api_key` |

## Rules

- **Fail closed.** A new authentication, access or limit check rejects the request when it cannot decide: a missing claim, an unreadable session, a store error. Ask before changing how an existing check decides.
- **Every chain that needs it.** A new access check goes into the main chain and, where it applies, `simpleArray` too ([internals.md](internals.md#how-a-request-is-served)). Keyless APIs skip authentication, so check `EnabledForSpec` does what you expect for them.
- **Decide from the session, never from the request.** Org, API access and limits come from the key's session and its policies, not from headers, query parameters or a body the client sends. A rule stored in the session or policy may test those values, as access conditions do; the request never supplies the rule.
- **Compare secrets in constant time** (`crypto/subtle` from the standard library), as `checkIsAPIOwner` does.
- **New control API endpoints** sit under `/tyk/`, so they inherit `checkIsAPIOwner` and mutual TLS. Do not register one on the main router to skip them.
- **Errors give the client no internals**: no stack traces, store errors, upstream addresses or key values in the response body. Keep existing status codes and bodies ([compatibility.md](compatibility.md)).

## Keys and logging

- Keys are stored under `storage.HashKey`, which hashes them when `hash_keys` is on. Look keys up through the same helper so both settings work.
- `hash_key_function` sets the algorithm for new keys. When it changes, `hash_key_function_fallback` lists the previous ones, so custom keys made before the change are still found. A new key lookup must try them, as `SessionDetail` in `gateway/auth_manager.go` does.
- Never log a key, token, password, certificate or session body. Log keys through `obfuscateKey` in `gateway/log_helpers.go`, which shows the last four characters unless `enable_key_logging` is on.
- Analytics records carry the hashed key when `hash_keys` is on (`gateway/analytics.go`); keep it that way for a new record field that holds a credential.

## Secrets in settings and API definitions

- A new secret setting in `config/config.go` carries `structviewer:"obfuscate"`, so `/config` and `/env` hide it.
- API definitions can name secrets as `env://`, `secrets://`, `consul://` and `vault://` references, resolved at load (`resolveSecrets` in `gateway/api_definition.go`). A new definition field that holds a secret supports them, and the resolved value is never written back to storage or returned by the control API.

## Certificates and TLS

Certificates are stored and read through the certificate manager in `certs/`. Mutual TLS for clients, upstreams and the control API, pinning, and the TLS versions and ciphers are set in `security` and `http_server_options` in `config/config.go`. A change here keeps the existing defaults: never lower the minimum TLS version or turn off verification by default.

## Changes that need a security reviewer

These need a security reviewer on the pull request, and the `security` lens of `/review`:

- authentication and access middleware, and anything that changes which requests reach the upstream;
- how sessions and policies combine (`internal/policy/`);
- the control API and its checks (`gateway/server.go`, `gateway/api.go`);
- key hashing, key and token storage, OAuth (`gateway/auth_manager.go`, `gateway/oauth_manager.go`);
- certificates, mutual TLS and TLS settings (`certs/`, `gateway/cert.go`, `internal/crypto/`);
- secret resolution and anything that writes settings or definitions out (`/config`, `/env`, exports);
- the RPC login and calls to MDCB (`rpc/`, `gateway/rpc_*.go`).
