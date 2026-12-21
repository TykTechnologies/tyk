# Tyk Gateway

## What this repo is

The Tyk Gateway: an open source API and AI gateway in Go for REST, GraphQL, TCP, gRPC and MCP. Redis holds its keys, sessions, quotas and caches.

This repository is public, and so are its pull requests. Never put customer names, support tickets, internal URLs, credentials or undisclosed vulnerability details in code, tests, commits or these files.

| Folder | What it holds |
|---|---|
| `gateway/` | The Gateway itself, one large flat package: server, loader, proxy, control API, middleware |
| `apidef/` | Classic API definition, its JSON schema, migrations and importers |
| `apidef/oas/` | Tyk OAS definition (`x-tyk-api-gateway`) and its conversion to and from Classic |
| `apidef/mcp/`, `apidef/streams/` | Schemas and validation for MCP and Streams APIs |
| `config/` | `tyk.conf` settings and `TYK_GW_*` environment variables |
| `user/` | Sessions and policies |
| `storage/`, `rpc/` | Redis storage; the RPC client to MDCB |
| `ee/` | Enterprise Edition code under a commercial licence (`ee/LICENSE-EE.md`) |
| `coprocess/`, `dlpython/`, `goplugin/` | gRPC, Python and Go plugins |
| `internal/` | Packages other repositories cannot import; prefer it for new code that does not need `gateway` internals |
| `ci/`, `tests/` | Release builds, container-based suites, regression and system tests |

File names in `gateway/` show the role: `mw_*` request middleware, `res_handler_*` response handlers, `api*` control API, `mcp_*` MCP, `rpc_*` RPC, `coprocess_*` plugins.

## How a request is served

`processSpec` in `gateway/api_loader.go` builds one middleware chain per HTTP API when APIs load, not per request. TCP and TLS APIs go through `loadTCPService` and have no middleware chain.

- **Order is behaviour.** In outline: version check, CORS, pre plugins, IP and certificate checks, authentication, post-auth plugins, access rights, rate limits and quotas, GraphQL and Streams, validation, transforms, URL rewrite, mock, cache, virtual endpoint, Go plugin, post plugins, proxy. Read `processSpec` before adding or moving a step, and test the neighbours it affects.
- **The chain differs by API.** Keyless APIs have no authentication, access rights or per-key limits, but per-API rate limits still apply. MCP APIs check the origin, limit the body size and parse JSON-RPC before the version check.
- **There is a second, shorter chain.** `processSpec` also builds `simpleArray`, used for the rate-limit status endpoint. Add a new access check to both where it applies.
- **Middleware** implements `TykMiddleware` (`gateway/middleware.go`). `EnabledForSpec` runs at load and keeps it out of the chain when unused; `ProcessRequest` runs on every request. Return `middleware.StatusRespond` when the response is already written.
- **A middleware that answers the request itself also records it**: analytics, access log and metrics, as the cache and mock middleware do. Analytics records for HTTP are built in both `handler_success.go` and `handler_error.go`: change both.
- **Responses** go through a separate chain of `TykResponseHandler`s.
- **One middleware instance serves concurrent requests.** Keep per-request state in the request context (`ctx/`, `internal/httpctx`), never in middleware fields. The context helpers change the request in place.
- **Looping runs another chain on the same request.** A URL rewrite or target of `tyk://<api>` or `tyk://self` carries the request context into the next chain, so clear values meant only for the first API, and expect a middleware to run twice. After a URL rewrite, rate limits and quotas apply to the looped request only when the URL has `check_limits=true`, as the public looping documentation describes. When an API's target URL is `tyk://<api>`, the second API's limits apply as normal.
- **A reload swaps the router while traffic flows.** An API whose definition has not changed usually keeps its old chain (`shouldReloadSpec` in `gateway/util.go`), so anything that depends on other state must refresh another way. Release goroutines and connections in `Unload`, and make it safe for requests still running on the old chain.

## API definitions: Classic and OAS

Every API has a Classic definition (`apidef.APIDefinition`); an OAS API also has an `oas.OAS` document. Much of the runtime reads the Classic fields, so a field both formats support must convert both ways.

When adding or changing a field:

1. Decide whether it is for both formats or OAS only. New OAS-only features follow `docs/dev/oas_only_feature_development.md` and must leave Classic APIs unchanged. Check `IsOAS` in `EnabledForSpec`, so the middleware stays out of Classic chains.
2. For both formats, implement `Fill` (Classic to OAS) and `ExtractTo` (OAS to Classic), and test the round trip. Rules: `docs/dev/apidef-oas.md`.
3. Update `apidef/oas/schema/x-tyk-api-gateway.json`, then run `task apidef-oas:lint`, which regenerates the strict copy. Never edit `x-tyk-api-gateway.strict.json` by hand.
4. Check whether `apidef/mcp/schema/` and `apidef/streams/schema/` need the same change: each has its own copy of `x-tyk-api-gateway.json`.
5. Add a new Classic field to `apidef/schema.json`. It rejects unknown fields and Dashboard validates Classic APIs against it, so a field missing there is refused.
6. Fields that OAS cannot express are listed in `TestOAS_ExtractTo_ResetAPIDefinition`; keep that list right.

## Where configuration comes from

`syncAPISpecs` in `gateway/server.go` chooses where API definitions come from. A change to loading, keys or policies must work in each mode it touches:

| Mode | Setting | API definitions |
|---|---|---|
| Standalone | neither below | Files in `app_path` |
| Dashboard | `use_db_app_configs` | Dashboard over HTTP |
| Data plane | `slave_options.use_rpc` | MDCB over RPC. When MDCB is unreachable (emergency mode) it loads a backup from Redis |

Policies have their own setting, `policies.policy_source`: `service` (Dashboard), `rpc` (MDCB), otherwise files.

On a data plane, `getGlobalMDCBStorageHandler` combines local Redis with MDCB, while `getGlobalStorageHandler` calls MDCB only. Choose deliberately.

A data-plane change must also be checked with MDCB unreachable.

**Several Gateways can share one Redis, and each has its own memory caches.** A new cache needs a way to be cleared on every node: a notification in `gateway/redis_signals.go`, and for data planes the key events in `gateway/rpc_storage_handler.go`.

A new setting needs a field in `config/config.go` with a doc comment, an entry in `cli/linter/schema.json`, and a default that leaves existing deployments unchanged. `go test ./cli/linter/...` checks the default configuration against the schema; run it without the `dev` tag. Code reads settings through `gw.GetConfig()`, never package globals: all state belongs to a `*Gateway`, and tests start several.

## Keys and policies

A key's limits and access come from its session combined with its policies. `internal/policy/apply.go` merges them each time a key is checked, so a new policy or access field needs merge rules there. Test it with no policy, one policy, several, and partitioned policies.

A new field in `user.AccessDefinition` also needs to be in `DBAccessDefinition` and its `ToRegularAD` in `gateway/policy.go`, which load policies from the Dashboard. If plugins need the field, add it to `coprocess/proto` and map it both ways in `gateway/coprocess_helpers.go`.

## Editions and build tags

| Build | Tags |
|---|---|
| Open source release | `goplugin` |
| Enterprise release | `goplugin,ee` (FIPS builds add `fips`) |
| CI tests | `goplugin dev` |

- `dev` turns on the Enterprise code that `ee` does, plus development-only settings in `config/development.go`. Release builds use only `goplugin`, `ee` and `fips`, so code behind `dev`, `jq` or `lua` does not ship. The `gateway/*_ee.go` files that join Enterprise code in have `//go:build ee || dev`; each has an open source counterpart with `//go:build !ee && !dev`. Change both sides together.
- When a change touches the `!ee && !dev` side, run its tests without the `dev` tag: `go test -tags goplugin ./gateway/ -run '^TestName$'`.
- Enterprise features belong in `ee/`. Import them only from files with the `ee || dev` tag, so they stay out of the open source build.

## Who depends on this repo

- **Dashboard, MDCB, Portal and Tyk Sync import it as a Go module.** Exported names in `apidef`, `certs`, `common`, `config`, `coprocess`, `header`, `lib`, `log`, `pkg`, `regexp`, `test` and `user` are a contract, including test helpers.
- **Customers' Go plugins compile against it.** The Go version, build flags and every shared dependency must match exactly, so a dependency or Go upgrade makes customers rebuild plugins. Do not change `go.mod` as a side effect, and explain each change in the pull request.
- **gRPC and Python plugins** use the messages in `coprocess/proto`. Add fields; never renumber or remove them.
- **MDCB and data planes run different versions.** An RPC change must work with an older peer.
- **Pump reads the analytics records** this repo writes. The record type lives in `TykTechnologies/tyk-pump`: change it there first.
- **Stored data outlives an upgrade.** Keys, sessions and policies in Redis must stay readable by the new version, and by the old one during a rolling upgrade.

## Build and test

- `task setup`: once, installs the development tools and git hooks.
- `go build -tags goplugin .`: open source build. Use `-tags goplugin,dev` to include Enterprise code. Go plugins need cgo.
- `go test -tags 'goplugin dev' ./gateway/ -run '^TestName$'`: one test. Tests in `gateway/` need Redis on `localhost:6379`.
- `task test:local`: the suite as CI runs it, against services already running. `task test:preflight` lists what is missing, such as the Python version and packages.
- `task lint`: what must pass before a push. It can rewrite files, so commit the result. CI fails when `go mod tidy` or code generation leaves changes.
- `go test -tags 'goplugin dev' ./gateway/ -run '^$' -bench '^BenchmarkName$' -benchmem`: one benchmark.

Writing tests:

- Test behaviour through the full HTTP stack: `StartTest`, `BuildAndLoadAPI`, then `ts.Run` with `test.TestCase`s. `TESTING.md` explains the framework; `gateway/testutil.go` has the current helper names.
- Tests share Redis and fixed ports, so CI runs them with `-p 1 -parallel 1`. Do not add `t.Parallel()` to a test that starts a Gateway.
- Cover both Classic and OAS when a feature supports both.
- Go plugin tests need the plugins built first: `task test:plugin:norace`, and `task test:plugin:race` for `-race`.
- API tests that cross Gateway and Dashboard live in `TykTechnologies/tyk-analytics` under `tests/api`. When both repositories change, give both branches the same name: CI looks for it.

## Conventions

- Everything in the chain runs on every request. Do work at load (`Init`, `EnabledForSpec`), not per request; avoid reading whole bodies and extra Redis calls. Add a `-benchmem` benchmark for changes to the hot path and put before and after numbers in the pull request.
- Upgrades must not change behaviour: add fields and settings, do not rename or remove them, and keep status codes and error bodies. When a change cannot be compatible, stop and ask.
- New authentication, access and limit checks fail closed: when one cannot decide, it rejects the request. Ask before changing how an existing check behaves.
- Never log keys, tokens or secrets.
- A control API change updates `swagger.yml` in the same pull request.
- Doc comments in `config/` and `apidef/oas/` feed the public reference documentation: write them for customers.
- Do not edit generated files by hand: `*.pb.go`, `*.gen.go`, mocks, the strict schema.
- Files in `.github/` and `ci/` whose header names gromit are generated in `TykTechnologies/gromit`; change them there.

## Branches and pull requests

Fixes land on `master` first, then go to release branches (`release-X.Y`, and `release-X.Y.Z` once frozen). For a release branch, set `BASE_BRANCH=release-X.Y` before `task lint` so it compares with the right base.

Tyk engineers: put the Jira key in both the branch name and the pull request title, for example `TT-1234-short-name` and `[TT-1234] Short title`; CI checks that they match.

## Limits

- Commit, push or open a pull request only when the user asks or the task grants write access.
- Never commit licence keys, local `tyk.conf` files or built plugins (`*.so`).
- Do not add a local-path `replace` to `go.mod`.

## Profile

`.agents/profile.yaml` holds the facts Tyk's shared engineering commands read: Jira project, branches, linked repositories, where the docs live, review lenses and how to read CI checks. Rules belong in this file.
