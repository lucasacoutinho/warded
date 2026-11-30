# Decision: a tenant's version is the sum of 32 stripes

Status: accepted on 2026-11-30. Closes [#4](https://github.com/lucasacoutinho/warded/issues/4).

## Problem

In 0.3.0 one row in `warded_tenants` held the version of a tenant. Every write locked it until its transaction ended, so writers in one tenant ran one at a time, and a slow transaction that wrote a tuple stalled every other permission write of the app.

## Decision

`warded_tenants` has up to 32 rows per tenant, one per stripe. A transaction that changes tuples bumps the stripe `abs(pg_backend_pid()) % 32`. The version is the sum of the stripes.

- **Caches and reads that span statements.** A later snapshot sees every commit an earlier one saw, and stripes only grow. Two snapshots with the same sum therefore saw the same commits (`striped_equal_version_same_history`).
- **`consistencyToken`.** Still a number. A write returns its own stripe after the bump plus the other stripes as its statement saw them, and every snapshot that includes the write reads at least that (`striped_token_covered`).
- **`readChanges`.** Sequence order is commit order only within a stripe, so a position holds the last sequence read in each stripe (`late_commit_not_skipped`). Across stripes the order follows cause: a change made after another one committed has the larger sequence, and changes of one tuple are serialized by its primary key.

## Measurements

Writes per second in `scripts/bench-pg-writes.mts` against Postgres 18.6 in a local container, where a commit takes about 5 ms.

| Case | Writers | Tenants | 0.3.0 | Striped |
| --- | --- | --- | --- | --- |
| New tuple | 1 | 1 | 137 | 136 |
| New tuple | 8 | 1 | 173 | 855 |
| New tuple | 32 | 1 | 230 | 2,318 |
| New tuple | 32 | 32 | 2,642 | 2,347 |
| Duplicate tuple | 32 | 1 | 245 | 5,236 |
| New tuple, 2 ms caller transaction | 32 | 1 | 127 | 2,236 |

A check costs the same with 1 and with 32 stripes (cached 0.76 and 0.71 ms, uncached 1.04 and 1.03 ms).

## Consequences

- Two writers whose connections share a stripe still wait for each other.
- Any change still invalidates every cached verdict of the tenant. A miss costs 1 to 2 ms now and a hit needs one statement as well, so narrower invalidation is not worth its bookkeeping.
- On a replica that lags, a version can reach a token through other commits before it includes the write that issued it. `minConsistencyToken` is exact on the primary only.
- 0.3.0 and 0.4.0 must not write to the same database. The migration renames `version` to `stripe_version` and changes the key, so 0.3.0 reads and writes fail afterwards instead of taking one stripe for the whole version.
- `TENANT_STRIPES` can be raised. Lowering it would hide changes of the removed stripes from `readChanges`.

## Alternatives

- **One version per object type.** Writes and checks of a consumer app concentrate on one type.
- **One version per hash shard of the object, with a vector in each cached verdict.** Narrows invalidation, needs a second set of shards for reverse reads, and still needs a per-tenant order for tokens and the changelog.
- **Transaction ids as tokens and changelog positions.** Removes the counter, but stored ids do not survive a dump and restore into another cluster, and a long write transaction anywhere in the database delays the changelog.
