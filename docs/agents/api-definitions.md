---
description: How Classic and Tyk OAS API definitions relate, and every place a new or changed field must go. Read before adding or changing an API definition field or building an OAS-only feature.
paths: ["apidef/**", "gateway/api_definition.go"]
---

# API definitions: Classic and OAS

Every API has a Classic definition (`apidef.APIDefinition`); an OAS API also has an `oas.OAS` document. Much of the runtime reads the Classic fields, so a field both formats support must convert both ways.

When adding or changing a field:

1. Decide whether it is for both formats or OAS only. New OAS-only features follow `docs/dev/oas_only_feature_development.md` and must leave Classic APIs unchanged. Check `IsOAS` in `EnabledForSpec`, so the middleware stays out of Classic chains.
2. For both formats, implement `Fill` (Classic to OAS) and `ExtractTo` (OAS to Classic), and test the round trip. Rules: `docs/dev/apidef-oas.md`.
3. Update `apidef/oas/schema/x-tyk-api-gateway.json`, then run `task apidef-oas:lint`, which regenerates the strict copy. Never edit `x-tyk-api-gateway.strict.json` by hand.
4. Check whether `apidef/mcp/schema/` and `apidef/streams/schema/` need the same change: each has its own copy of `x-tyk-api-gateway.json`.
5. Add a new Classic field to `apidef/schema.json`. It rejects unknown fields and Dashboard validates Classic APIs against it, so a field missing there is refused. For a feature with a `Disabled` flag, also set the flag in `SetDisabledFlags` in `apidef/migration.go`: without it, a feature that is on by default in Classic turns itself on for OAS APIs (`docs/dev/apidef-oas.md`).
6. Fields that OAS cannot express are listed in `TestOAS_ExtractTo_ResetAPIDefinition`; keep that list right.

Tests cover both Classic and OAS when a feature supports both ([testing.md](testing.md)).
