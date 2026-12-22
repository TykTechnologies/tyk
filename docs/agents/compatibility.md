---
description: What other repositories, customers' plugins and running deployments rely on, and the rules for changing it. Read before changing an exported package, a setting, an RPC call, a plugin message, stored data, or anything another repository uses.
paths: ["apidef/**", "certs/**", "common/**", "config/**", "coprocess/**", "header/**", "lib/**", "log/**", "pkg/**", "regexp/**", "test/**", "user/**", "rpc/**", "gateway/rpc_*.go", "cli/linter/**", "go.mod"]
---

# Compatibility

Existing deployments, the repositories that import this one, and customers' plugins must keep working after an upgrade. Add fields and settings; do not rename or remove them, and keep status codes and error bodies. When a change cannot be compatible, stop and ask.

## Who depends on this repo

- **Dashboard, MDCB, Portal and Tyk Sync import it as a Go module.** Exported names in `apidef`, `certs`, `common`, `config`, `coprocess`, `header`, `lib`, `log`, `pkg`, `regexp`, `test` and `user` are a contract, including test helpers.
- **Some `gateway` test helpers are a contract too.** `pkg/alias/gateway` re-exports names such as `StartTest`, `InitTestMain` and `CreateStandardSession` from `gateway/testutil.go`, and the Dashboard's tests use them. Keep their names, signatures and behaviour.
- **Customers' Go plugins compile against it.** The Go version, build flags and every shared dependency must match exactly, so a dependency or Go upgrade makes customers rebuild plugins. Do not change `go.mod` as a side effect, and explain each change in the pull request.
- **gRPC and Python plugins** use the messages in `coprocess/proto`. Add fields; never renumber or remove them. After a change, regenerate the Go bindings in `coprocess/` with the `protoc-gen-go` version their header names. `task generate` in `coprocess/proto` can run `go get -u`, so check that `go.mod` and `go.sum` did not change. It also rewrites the Python and Ruby bindings: leave those out unless the change needs them, and say in the pull request that they were not regenerated, because Python and Ruby plugins cannot use a new field until they are.
- **When a change also needs Dashboard or MDCB, the Gateway pull request merges first**; they then move their pin to it. Base it on the Gateway branch that matches theirs: `master` for `master`, the same `release-X.Y` for a release. A new RPC function goes in `dispatcherFuncs` in `gateway/rpc_storage_handler.go`, and MDCB adds its side.
- **MDCB and data planes run different versions.** An RPC change must work with an older peer.
- **The RPC request types in `apidef/rpc.go` are shared with MDCB.** Adding a field to `DefRequest`, `InboundData`, `GroupLoginRequest` or `GroupKeySpaceRequest` needs a matching MDCB change. Have both pull requests ready before merging this one.
- **What MDCB sends back is a contract too.** API definitions, policies and the client IdP registry arrive as JSON. A new field reaches a data plane only when MDCB passes it on, so check MDCB's side, and treat a missing field as today's behaviour.
- **Pump reads the analytics records** this repo writes. The record type lives in `TykTechnologies/tyk-pump`: change it there first.
- **Stored data outlives an upgrade.** Keys, sessions and policies in Redis must stay readable by the new version, and by the old one during a rolling upgrade.

## Settings

A new setting needs a field in `config/config.go` with a doc comment, an entry in `cli/linter/schema.json`, and a default that leaves existing deployments unchanged. `go test ./cli/linter/...` checks the default configuration against the schema; run it without the `dev` tag.

## API definitions

New API definition fields follow [api-definitions.md](api-definitions.md): both formats, every schema copy, and Dashboard's validation of Classic APIs.
