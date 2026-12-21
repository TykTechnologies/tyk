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

## Build and run

- `task setup`: once, installs the development tools and git hooks.
- `go build -tags goplugin .`: open source build. `-tags goplugin,ee` builds the Enterprise edition. `dev` also turns on Enterprise code, plus development-only settings, so keep it for tests and local runs ([docs/agents/testing.md](docs/agents/testing.md#editions-and-build-tags)). Go plugins need cgo.

## Tests

- `go test -tags 'goplugin dev' ./gateway/ -run '^TestName$'`: one test. Tests in `gateway/` need Redis on `localhost:6379`.
- `task test:local`: the suite as CI runs it, against services already running. `task test:preflight` lists what is missing, such as the Python version and packages.
- `task lint`: what must pass before a push. It can rewrite files, so commit the result. CI fails when `go mod tidy` or code generation leaves changes.
- `go test -tags 'goplugin dev' ./gateway/ -run '^$' -bench '^BenchmarkName$' -benchmem`: one benchmark.
- Build tags, how to write a test and plugin tests: [docs/agents/testing.md](docs/agents/testing.md).

## Branches

Fixes land on `master` first, then go to release branches (`release-X.Y`, and `release-X.Y.Z` once frozen). For a release branch, set `BASE_BRANCH=release-X.Y` before `task lint` so it compares with the right base. Backports are cherry-picks the release bot opens from a comment on the merged pull request.

Tyk engineers: put the Jira key in both the branch name and the pull request title, for example `TT-1234-short-name` and `[TT-1234] Short title`; CI checks that they match.

## Conventions

- Everything in the chain runs on every request. Do work at load (`Init`, `EnabledForSpec`), not per request; avoid reading whole bodies and extra Redis calls. Add a `-benchmem` benchmark for changes to the hot path and put before and after numbers in the pull request.
- Upgrades must not change behaviour: add fields and settings, do not rename or remove them, and keep status codes and error bodies. When a change cannot be compatible, stop and ask. Details: [docs/agents/compatibility.md](docs/agents/compatibility.md).
- New authentication, access and limit checks fail closed: when one cannot decide, it rejects the request. Ask before changing how an existing check behaves.
- Never log keys, tokens or secrets. Access checks, key handling and secrets: [docs/agents/security.md](docs/agents/security.md).
- Enterprise features belong in `ee/`. Import them only from files with the `ee || dev` tag, so they stay out of the open source build.
- A control API change updates `swagger.yml` in the same pull request.
- Doc comments in `config/` and `apidef/oas/` feed the public reference documentation: write them for customers.
- Do not edit generated files by hand: `*.pb.go`, `*.gen.go`, mocks, the strict schema.
- Files in `.github/` and `ci/` whose header names gromit are generated in `TykTechnologies/gromit`; change them there.

## Outside this repo

- `TykTechnologies/tyk-analytics` (Dashboard), `TykTechnologies/tyk-sink` (MDCB), Portal and Tyk Sync import this repository as a Go module.
- `TykTechnologies/tyk-pump` reads the analytics records this repository writes; the record type lives there.
- `TykTechnologies/gromit` generates the CI files marked with its name.

What each of them relies on, and the order to merge in: [docs/agents/compatibility.md](docs/agents/compatibility.md).

## Profile

`.agents/profile.yaml` holds the facts Tyk's engineering tooling reads: Jira project, branches, linked repositories, the kyt environment for local checks, where the docs and topic files live, the Proof project for coverage checks, review lenses and how to read CI checks. `.agents/verify.yaml` says how `/verify` builds and tests the Gateway after merge. Both follow the schema copies in `.agents/`. Rules stay in Markdown: this file and `docs/agents/`.

## Limits

- Commit, push or open a pull request only when the user asks or the task grants write access.
- Never commit licence keys, local `tyk.conf` files or built plugins (`*.so`).
- Do not add a local-path `replace` to `go.mod`.

## Read when

| File | Read when |
|---|---|
| [docs/agents/internals.md](docs/agents/internals.md) | Adding or moving middleware, changing how APIs, policies or settings load, adding a cache, or changing how keys and policies combine |
| [docs/agents/api-definitions.md](docs/agents/api-definitions.md) | Adding or changing a field in a Classic or OAS API definition, or building an OAS-only feature |
| [docs/agents/compatibility.md](docs/agents/compatibility.md) | Changing an exported package, a setting, an RPC call, a plugin message, stored data, or anything another repository uses |
| [docs/agents/testing.md](docs/agents/testing.md) | Adding or changing a test, choosing build tags, or deciding whether a pull request is ready |
| [docs/agents/security.md](docs/agents/security.md) | Touching authentication or access middleware, the control API, keys, certificates, secrets in settings or definitions, or what the Gateway logs |
| [docs/agents/pitfalls.md](docs/agents/pitfalls.md) | A CI check fails for no clear reason, running the suite locally, or changing `go.mod` or a workflow |
