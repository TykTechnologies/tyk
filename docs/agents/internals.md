---
description: How the Gateway serves a request, where API definitions, policies and settings come from, and how keys and policies combine. Read before adding or moving middleware, changing how anything loads, adding a cache, or changing keys and policies.
paths: ["gateway/api_loader.go", "gateway/middleware.go", "gateway/mw_*.go", "gateway/server.go", "gateway/policy.go", "gateway/redis_signals.go", "gateway/idp_registry.go", "gateway/rpc_*.go", "internal/policy/**", "config/**", "user/**"]
---

# Internals

## How a request is served

`processSpec` in `gateway/api_loader.go` builds one middleware chain per HTTP API when APIs load, not per request. TCP and TLS APIs go through `loadTCPService` and have no middleware chain.

- **Order is behaviour.** In outline: version check, CORS, pre plugins, IP and certificate checks, authentication, post-auth plugins, access rights, rate limits and quotas, GraphQL and Streams, validation, transforms, URL rewrite, mock, cache, virtual endpoint, Go plugin, post plugins, proxy. Read `processSpec` before adding or moving a step, and test the neighbours it affects.
- **The chain differs by API.** Keyless APIs have no authentication, access rights or per-key limits, but per-API rate limits still apply. MCP APIs check the origin, limit the body size and parse JSON-RPC before the version check.
- **There is a second, shorter chain.** `processSpec` also builds `simpleArray`, used for the rate-limit status endpoint. Add a new access check to both where it applies.
- **Middleware** implements `TykMiddleware` (`gateway/middleware.go`). `EnabledForSpec` runs at load and keeps it out of the chain when unused; `ProcessRequest` runs on every request. Return `middleware.StatusRespond` when the response is already written.
- **A middleware that answers the request itself also records it**: analytics, access log and metrics, as the cache and mock middleware do. Analytics records for HTTP are built in both `handler_success.go` and `handler_error.go`: change both.
- **Responses** go through a separate chain of `TykResponseHandler`s.
- **Some responses never end.** Server-sent events are flushed as they arrive, and SSE, WebSocket and gRPC streaming traffic is kept out of the response copy that caching and recording use (`gateway/reverse_proxy.go`, `internal/httputil/streaming.go`). A response handler that reads the whole body blocks such a stream: skip streaming responses, and test with one.
- **One middleware instance serves concurrent requests.** Keep per-request state in the request context (`ctx/`, `internal/httpctx`), never in middleware fields. The context helpers change the request in place.
- **Looping runs another chain on the same request.** A URL rewrite or target of `tyk://<api>` or `tyk://self` carries the request context into the next chain, so clear values meant only for the first API, and expect a middleware to run twice. After a URL rewrite, rate limits and quotas apply to the looped request only when the URL has `check_limits=true`, as the public looping documentation describes. When an API's target URL is `tyk://<api>`, the second API's limits apply as normal.
- **A reload swaps the router while traffic flows.** An API whose definition has not changed usually keeps its old chain (`shouldReloadSpec` in `gateway/util.go`), so anything that depends on other state must refresh another way. Release goroutines and connections in `Unload`, and make it safe for requests still running on the old chain.

## Where configuration comes from

`syncAPISpecs` in `gateway/server.go` chooses where API definitions come from. A change to loading, keys or policies must work in each mode it touches:

| Mode | Setting | API definitions |
|---|---|---|
| Standalone | neither below | Files in `app_path` |
| Dashboard | `use_db_app_configs` | Dashboard over HTTP |
| Data plane | `slave_options.use_rpc` | MDCB over RPC. When MDCB is unreachable (emergency mode) it loads a backup from Redis |

Policies have their own setting, `policies.policy_source`: `service` (Dashboard), `rpc` (MDCB), otherwise files.

The client IdP registry (`gateway/idp_registry.go`) maps an identity provider's tokens to policies for each API. It comes from the Dashboard or MDCB, with the same Redis backup when MDCB is unreachable, and has no file mode. A `ClientIdPChanged` notification reloads it without reloading APIs.

On a data plane, `getGlobalMDCBStorageHandler` combines local Redis with MDCB, while `getGlobalStorageHandler` calls MDCB only. Choose deliberately.

A data-plane change must also be checked with MDCB unreachable.

**Several Gateways can share one Redis, and each has its own memory caches.** A new cache needs a way to be cleared on every node: a notification in `gateway/redis_signals.go`, and for data planes the key events in `gateway/rpc_storage_handler.go`.

Code reads settings through `gw.GetConfig()`, never package globals: all state belongs to a `*Gateway`, and tests start several. Adding a setting: [compatibility.md](compatibility.md).

## Keys and policies

A key's limits and access come from its session combined with its policies. `internal/policy/apply.go` merges them each time a key is checked, so a new policy or access field needs merge rules there. Test it with no policy, one policy, several, and partitioned policies.

**JWT sessions are shared.** `processCentralisedJWT` in `gateway/mw_jwt.go` stores a session under the organisation and the token's identity, not the API or the identity provider, except on claims-only APIs. A change to how a JWT gets its policies must also be tested with an existing session, a second API and a second provider.

A new field in `user.AccessDefinition` also needs to be in `DBAccessDefinition` and its `ToRegularAD` in `gateway/policy.go`, which load policies from the Dashboard. If plugins need the field, add it to `coprocess/proto` and map it both ways in `gateway/coprocess_helpers.go`.
