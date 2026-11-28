# Warded LDD behavioral specification

This document defines the behavioral contracts, formal proof obligations (O1 through O17), premises, and trust boundaries for Warded, a TypeScript and Effect v4 implementation of OpenFGA 1.1 / Zanzibar ReBAC and ABAC developed using Lean Driven Development (LDD).

## Scope

- **Relation-graph authorization (OpenFGA 1.1 & 1.2)**:
  - Direct tuples (`this`), type restrictions (`[user]`, `[user:*]`, `[group#member]`), wildcards (`user:*`), userset indirection (`group:eng#member`), reflexive userset identity (`o#r` on `(o, r)`).
  - Computed usersets (`define viewer: writer`).
  - Tuple-to-userset (`define viewer: viewer from parent`), restricted to concrete object targets allowed by the tupleset relation's direct restrictions.
  - Set rewrite algebra: `union` (`or`), `intersection` (`and`), `exclusion` (`but not`), with cycle-, depth-, and condition-error-safe 5-valued resolution (`allowed | denied | cycle | depthExceeded | conditionError`).
  - Modular authorization models (`schema 1.2`, `module <name>`, `extend type <name>`) via `composeModularDsl`.
- **Conditional tuples and ABAC (CEL)**:
  - Named `condition name(params...) { expr }` declarations bound to specific type-restriction facets (`[user with cond]`, `[user:* with cond]`, `[group#member with cond]`) and inline `$expression` tuples.
  - Zero-dependency CEL evaluator (`packages/warded/src/cel.ts`) covering `bool`, `int`, `uint`, `double`, `string`, `timestamp` (strict RFC 3339 with explicit timezone), `duration`, `ipaddress` (`in_cidr` over IPv4 and IPv6), `list`, `map`, `any`, and macros (`has`, `exists`, `all`, `filter`, `exists_one`, `map`).
  - Evaluator bounds: AST nesting and evaluation depth capped at 64, evaluation step budget capped at 10,000, null-prototype maps with own-property lookups only, private symbol-branded internal temporal/IP values, and a pure-TypeScript linear-time Thompson NFA engine for `matches()` (pattern max 512 chars, subject max 4,096 chars, max 1,024 NFA states, `O(states * subject)` worst-case time).
  - Supported `matches()` regex syntax: literals, `.`, anchors (`^`, `$`, `\A`, `\z`, `\b`, `\B`), character classes (`[...]` / `[^...]` with ranges), shorthand classes (`\d`, `\D`, `\w`, `\W`, `\s`, `\S`), control and hex escapes (`\n`, `\r`, `\t`, `\f`, `\v`, `\0`, `\xHH`, `\uHHHH`), escaped punctuation, groups (`(...)`, `(?:...)`), alternation (`|`), and quantifiers (`*`, `+`, `?`, `{m,n}`, lazy modifiers). Unsupported syntax (backreferences `\1`-`\9`/`\k`, lookarounds `(?=...)`/`(?!...)`/`(?<=...)`, inline flags `(?i)`, Unicode property classes `\p{...}`, octal escapes, and other unrecognized alphanumeric escapes) fails closed with `CelEvalError`; constant regex literals in model conditions are validated eagerly by `validateModel`. Existing models using inline flags or Unicode property classes must rewrite them using explicit character classes before loading.
- **Supported OpenFGA 1.1 HTTP/SDK interfaces and typed schema builders**:
  - First-class callable entity handles (`entity`), typed CEL conditions (`cond`, `t`, `cel`), schema builders (`defineModel`, `extendModel`, `reduceModel`, `diffModels`), plain async Promise client (`createWarded`, `createWardedFromLayer`), and schema-bound Effect client (`Warded.forModel`).
  - Store lifecycle (`createStore`, `getStore`, `listStores`, `deleteStore` with atomic tenant purge on Postgres).
  - DSL parser/formatter (`parseDsl`, `formatDsl`, `composeModularDsl`), OpenFGA JSON conversion (`toOpenFgaJson`, `fromOpenFgaJson`, `toOpenFgaExpandTree`), and semantic model validator (`validateModel`, including condition CEL syntax validation).
  - Versioned immutable authorization models (`writeAuthorizationModel`, `readAuthorizationModel`, `readAuthorizationModels`).
  - Tuple writes with required model validation (unless `validate: false`) and strict conflict modes (`onDuplicate`, `onMissing`), paginated filtered reads (`read`), append-only changelog (`readChanges`), native Effect indexed `check`, `allowed`, `batchCheck`, `expand`, `listObjects`, `streamListObjects`, `listUsers`, consistency preferences (`MINIMIZE_LATENCY`, `HIGHER_CONSISTENCY`, enforced `minConsistencyToken`), and stored `assertions` (`writeAssertions`, `readAssertions`, `runAssertions`).
- **Adapters, HTTP server, and CLI**:
  - `@warded/pg`: Drizzle `1.0.0-rc.6` + Effect v4 Postgres store, Promise client (`createPgWarded`), generated SQL migrations, single-roundtrip MVCC-atomic check bootstrap (via `WardedBackendFastPath`), batched multi-row tuple writes, changelog, versioned models, assertions, store registry, atomic store deletion, transactional `REPEATABLE READ` snapshots, and Postgres Row-Level Security (`ENABLE` + `FORCE ROW LEVEL SECURITY`, `WardedPgRlsLive`).
  - `@warded/http`: OpenFGA-compatible Effect `HttpApi` server (Store CRUD, NDJSON `streamed-list-objects` evaluating candidate objects incrementally from the tenant snapshot, OpenFGA wire `expand`, optional constant-time Bearer pre-shared key and HTTPS OIDC/JWKS asymmetric JWT auth with required `audience` via `effect/jose`), Web Fetch handler, OpenAPI 3.1.0 generator, and typed `HttpApiClient`.
  - `@warded/better-auth`: `betterAuthEntities`, `createWardedBetterAuth` (`can`, `allowed`, `listObjects`, `write`, `organizationHooks`, `plugin`), browser-safe `wardedClient` (`@warded/better-auth/client`), organization/member/invitation/team after-hook sync with `onSyncError`, application-wired SCIM sync helpers (`syncBetterAuthEventInTx`), and fail-closed session permission endpoints (`/warded/check`, `/warded/batch-check`, `/warded/list-objects`).
  - `@warded/cli`: CLI and standalone Node HTTP server (`warded model validate`, `warded model transform`, `warded model test`, `warded serve` with bounded request body size).
- **Explicitly outside Warded's scope**:
  - Native gRPC/protobuf wire transport (Warded exposes OpenFGA-compatible HTTP/JSON + Effect `HttpApi` + OpenAPI 3.1.0).
  - MySQL and SQLite storage backends (Warded targets Postgres via Drizzle `1.0.0-rc.6` and in-memory stores).
  - Bundled browser Playground UI and per-store RBAC inside `@warded/http`'s built-in PSK/OIDC middleware (built-in HTTP credentials authorize all `/stores/*` routes; scope per store via `verifyToken` or an upstream gateway).

## Core contracts

| Dimension | Specification |
| --- | --- |
| **Inputs** | `AuthModel` (types, relations, rewrites, direct restrictions, optional conditions), stored `List Tuple` (or `List TenantTuple`), condition evaluator `CondEval : Tuple -> CondOutcome`, query `(user, object, relation)`, optional `maxDepth : Nat` (default 26, i.e. 25 recursive hops plus root). |
| **Preconditions** | The pure Lean core is total on all finite models and tuple lists. At the SDK/HTTP boundary, `Check`, `ListObjects`, `ListUsers`, `Expand`, and `Write` validate references, pagination tokens, timestamps, and contextual tuples, failing with typed `WardedValidationError` (codes 2000, 2021, 2022, 2027) or `ResolutionTooComplexError` (code 2002). |
| **Pure outcomes vs. SDK errors** | Pure evaluation returns 5-valued `CheckOutcome`: `allowed`, `denied`, `cycle` (top-level `false`), `depthExceeded`, or `conditionError`. The strict SDK (`checkStrict`, `Warded.check`, HTTP `/check`) maps `allowed` to `{ allowed: true }`, `denied`/`cycle` to `{ allowed: false }`, `depthExceeded` to `ResolutionTooComplexError` (code 2002), and `conditionError` to `WardedValidationError` (code 2000). |
| **Invariants** | (1) `Allows` and `Denies` are disjoint. (2) Exclusion never grants access when `subtract` hits `cycle`, `depthExceeded`, or `conditionError`. (3) `ListObjects` and concrete `ListUsers` agree with `Check` over the modeled finite tuple set. (4) Tenant A queries are invariant under Tenant B writes, deletes, batches, and store purges. (5) Stored tuples violating `directRestrictions` (including condition binding mismatches) cannot escalate access. (6) Monotonic store version tokens prevent stale post-revocation cache reads. (7) Indexed `(object, relation)` lookup yields the exact same 5-valued outcome as full-list scanning. |
| **Termination** | Total structural recursion in Lean 4 (no `partial`); every query terminates on arbitrary cyclic and conditional graphs. |

## Formal obligations ledger

All 35 theorems below are proved in `lean/Warded/` under Lean 4.35.0 using zero `sorry` and only Lean's standard foundational axioms (`propext`, `Classical.choice`, `Quot.sound`), audited by `lean/Warded/Verify.lean`.

| ID | Property | Lean theorem(s) | Covered implementation |
| --- | --- | --- | --- |
| O1 | Specification consistency (never both allows and denies) | `Warded.Spec.allows_denies_disjoint` | Independent semantics `Allows` / `Denies` |
| O2 | Evaluator soundness for allow verdicts | `Warded.Proofs.evalCheck_sound_allowed`, `check_sound` | `Warded.Eval.evalCheck`, `Warded.Eval.check` |
| O3 | Evaluator soundness for deny verdicts | `Warded.Proofs.evalCheck_sound_denied` | `Warded.Eval.evalCheck` |
| O4 | Evaluator completeness on finite cycle-free derivations | `Warded.Proofs.evalCheck_complete_allows`, `evalCheck_complete_denies` | `Warded.Eval.evalCheck` |
| O5 | Termination on all graphs including cyclic conditional exclusion | Kernel totality of `Warded.Eval.evalCheck`, `evalCheckIndexed`, `listObjects`, `listUsersConcrete`, `expand`, `batchCheck` | `Warded.Eval.*` |
| O6 | Cycle, depth, and condition-error safety through exclusion (`but not`) | `Warded.Proofs.exclusion_cycle_safe`, `exclusion_depth_safe`, `exclusion_condError_safe`, `true_butnot_cycle_returns_false` | `Warded.Types.CheckOutcome.exclude`, `Warded.Eval.evalExprWith` |
| O7 | `Check` / `ListObjects` equivalence | `Warded.Proofs.listObjects_iff_check` | `Warded.Eval.listObjects` |
| O8 | `Check` / `ListUsers` equivalence (concrete users) | `Warded.Proofs.listUsersConcrete_iff_check` | `Warded.Eval.listUsersConcrete` |
| O9 | Multi-tenant non-interference (write, delete, batch, list queries) | `Warded.Proofs.tenant_isolation_write`, `tenant_isolation_delete`, `tenant_isolation_batch`, `tenant_isolation_listObjects_write`, `tenant_isolation_listUsers_write` | `Warded.Eval.checkTenant`, `mutateBatchTenant`, `listObjectsTenant`, `listUsersTenant` |
| O10 | Positive monotonicity (exclusion-free models) and direct revocation witness | `Warded.Spec.allows_monotone_positive`, `Warded.Proofs.direct_write_grants_and_delete_revokes` | `Warded.Spec.Allows`, `Warded.Eval.check` |
| O11 | Type-restriction and condition-facet enforcement (non-escalation) | `Warded.Proofs.invalid_direct_tuple_no_escalation` | `Warded.Eval.evalCheck`, `Warded.Eval.check` |
| O12 | Consistency token monotonicity and no stale cache read after revocation | `Warded.Proofs.versioned_write_strictly_increases`, `versioned_delete_strictly_increases`, `versioned_batch_strictly_increases`, `versioned_cache_no_stale_read`, `versioned_cache_invalidated_after_delete` | `Warded.Eval.VersionedStore`, `lookupCachedCheck` |
| O13 | `Expand` direct-leaf soundness | `Warded.Proofs.expand_direct_leaf_sound` | `Warded.Eval.expand` |
| O14 | Indexed `(object, relation)` lookup equivalence | `Warded.Proofs.evalCheckIndexed_eq_evalCheck` | `Warded.Eval.evalCheckIndexed` |
| O15 | Store/tenant purge completeness, isolation, and version bump | `Warded.Proofs.purge_tenant_clears_target`, `purge_tenant_isolation`, `tenant_isolation_purge_check`, `versioned_purge_strictly_increases` | `Warded.Eval.purgeTenant`, `VersionedStore.purge` |
| O16 | `BatchCheck` indexed/full consistency and allow soundness | `Warded.Proofs.batchCheck_item_sound_allowed`, `batchCheck_eq_full_map` | `Warded.Eval.batchCheck` |
| O17 | Contextual tuple soundness and tenant isolation | `Warded.Proofs.contextual_check_sound_allowed`, `contextual_check_tenant_isolated` | `Warded.Eval.evalCheckWithContextual` |

## Trust boundaries and production correspondence

1. **Lean 4 kernel and compiler**: Trusted computing base for `lean/Warded/` and the compiled `warded-oracle` executable.
2. **Lean-to-TypeScript translation boundary**: `packages/warded/src/eval.ts` is an optimized TypeScript implementation (bucketed tuple indexes, Kleene-safe DAG memoization, reverse-BFS candidate pruning) rather than mechanically extracted Lean code. Its equivalence to `Warded.Eval` is verified empirically via differential fuzzing against `warded-oracle` across randomized cyclic, exclusion, wildcard, TTU, indexed, and conditional graphs plus all 187 official OpenFGA 1.1 conformance suites (`consolidated_1_1_tests.yaml` and `abac_tests.yaml`).
3. **CEL runtime boundary**: In Lean, condition evaluation is parameterized over an abstract oracle `CondEval : Tuple -> CondOutcome`. Parsing and evaluating concrete CEL expressions (`packages/warded/src/cel.ts`) sits outside the Lean kernel and is verified by all 34 official `abac_tests.yaml` suites plus unit tests for `has()`, `map()`, timestamp/duration accessors, prototype isolation, branded values, depth/step caps, and linear-time Thompson NFA regex matching.
4. **Database, HTTP, CLI, and authentication runtime boundary**: `@warded/pg` (Drizzle `1.0.0-rc.6` + Postgres/PGlite), `@warded/http` (Effect `HttpApi`), `@warded/better-auth`, and `@warded/cli` sit outside the Lean kernel and are verified by runtime integration tests (PGlite migrations, atomic store delete, non-superuser `FORCE ROW LEVEL SECURITY` execution, Fetch/HttpApiClient/NDJSON/OIDC/PSK auth tests, live Better Auth + PGlite E2E and cross-tenant isolation tests, and Node HTTP server CLI tests).
