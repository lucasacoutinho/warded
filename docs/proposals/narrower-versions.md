# Proposal: versions narrower than a tenant

Status: open, needs a decision. Tracks the second half of [#4](https://github.com/lucasacoutinho/warded/issues/4). The first half, not moving the version for a write that changes nothing, is implemented.

## Problem

One row in `warded_tenants` holds the version of a whole tenant. Four things depend on it:

| Dependent | What it needs from the version |
| --- | --- |
| Check and list caches | Equal version means the same tuples (O12) |
| Reads that span statements | Equal version on every statement means one state of the tenant |
| `consistencyToken` and `minConsistencyToken` | A total order per tenant |
| `readChanges` | The row lock makes sequence order equal commit order |

The cost is that writers in one tenant wait for each other, and any change empties the tenant's cache.

Measured with `scripts/bench-pg-writes.mts` against Postgres 18.6 in a local container, where a commit takes about 5 ms. "Before" is `1a98a5b`.

| Case | Writers | Tenants | Before (writes/s) | After (writes/s) |
| --- | --- | --- | --- | --- |
| New tuple | 1 | 1 | 137 | 154 |
| New tuple | 8 | 1 | 173 | 235 |
| New tuple | 32 | 1 | 230 | 209 |
| New tuple | 32 | 32 | 2,642 | 2,871 |
| Duplicate tuple | 32 | 1 | 245 | 5,247 |
| New tuple, 2 ms caller transaction | 32 | 1 | 127 | 146 |
| New tuple, 2 ms caller transaction | 32 | 32 | 2,521 | 2,245 |

More writers do not help within a tenant. The ceiling is one commit at a time.

## Options

### A. Keep the tenant version

Nothing to build. Single-tenant apps live with the ceiling, and can split independent domains into tenants.

### B. One version per object type

A small table keyed by `(tenant_id, object_type)`. A verdict stores the versions of the types its reads touched. It helps when writes and checks concentrate on different types. In a consumer app both concentrate on `profile`, so it changes little.

### C. One version per hash shard of the object

Versions keyed by `(tenant_id, shard)`, where `shard = hash(object_type, object_id) mod N`. A write bumps the shards of the objects it changes, in ascending order so that two batches cannot deadlock. A verdict stores a small vector with the version of each shard its buckets came from, and is valid while every entry matches.

`listObjects` reads by user, which no object shard covers. It needs a second set of shards keyed by user, or it keeps validating against the tenant.

### D. C without the tenant row lock

With C alone a write still locks the tenant row to issue its token, so C narrows invalidation and leaves the ceiling in place. Removing the ceiling means replacing that total order:

- Tokens become transaction ids (`pg_current_xact_id()`), and `minConsistencyToken` becomes "this transaction is visible", which a primary always satisfies. Tokens stop being small consecutive integers, so this is a breaking change.
- `readChanges` returns only rows older than `pg_snapshot_xmin(pg_current_snapshot())`, because sequence order no longer equals commit order.
- Reads that span statements compare shard vectors instead of one number.

## Effect on the proofs

O12 changes from one number to a vector: a cached verdict is valid when every shard it read is unchanged. That needs a statement that evaluation depends only on the buckets it read. O18 (`evalPartial_sound`) already provides it, so C is a corollary rather than a new model. D also needs a visibility order in place of `<` on versions.

## Recommendation

Stay on A for now. Then, if a consumer shows a low cache hit rate under steady writes, build C: it is additive, keeps tokens and the changelog as they are, and the proof is mostly there. Build D only for a consumer that needs more writes per second in one tenant than one commit at a time allows, because it breaks tokens.

## Decision

Pending.
