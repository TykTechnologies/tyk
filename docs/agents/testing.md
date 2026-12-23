---
description: Which build tags each build and test run uses, how to write a Gateway test, and which tests a change needs. Read before adding or changing a test, choosing build tags, or deciding whether a pull request is ready.
paths: ["**/*_test.go", "gateway/testutil.go", "test/**", "tests/**", "Taskfile.yml", ".taskfiles/**"]
---

# Testing

Commands for one test, the suite, lint and benchmarks are in [AGENTS.md](../../AGENTS.md#tests).

## Editions and build tags

| Build | Tags |
|---|---|
| Open source release | `goplugin` |
| Enterprise release | `goplugin,ee` (FIPS builds add `fips`) |
| CI tests | `goplugin dev` |

CI runs the tests with Redis 7. Which pull requests it skips, and the local setup the suite needs: [pitfalls.md](pitfalls.md).

- `dev` turns on the Enterprise code that `ee` does, plus development-only settings in `config/development.go`. Release builds use only `goplugin`, `ee` and `fips`, so code behind `dev`, `jq` or `lua` does not ship. The `gateway/*_ee.go` files that join Enterprise code in have `//go:build ee || dev`; each has an open source counterpart with `//go:build !ee && !dev`. Change both sides together.
- When a change touches the `!ee && !dev` side, run its tests without the `dev` tag: `go test -tags goplugin ./gateway/ -run '^TestName$'`.

## Writing tests

- Test behaviour through the full HTTP stack: `StartTest`, `BuildAndLoadAPI`, then `ts.Run` with `test.TestCase`s. `TESTING.md` explains the framework; `gateway/testutil.go` has the current helper names.
- Tests share Redis and fixed ports, so CI runs them with `-p 1 -parallel 1`. Do not add `t.Parallel()` to a test that starts a Gateway.
- Cover both Classic and OAS when a feature supports both.
- Go plugin tests need the plugins built first: `task test:plugin:norace`, and `task test:plugin:race` for `-race`.
- A new policy or access field is tested with no policy, one policy, several, and partitioned policies ([internals.md](internals.md#keys-and-policies)).

## Across repositories

API tests that cross Gateway and Dashboard live in `TykTechnologies/tyk-analytics:tests/api`. When both repositories change, give both branches the same name: CI looks for it.
