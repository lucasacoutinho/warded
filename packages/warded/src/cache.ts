import { formatObjectRef, formatUserRef, type CheckOutcome, type ObjectRef, type UserRef } from "./types.ts";

export interface CheckCacheEntry {
  readonly tenantId: string;
  readonly modelId: string;
  readonly user: UserRef;
  readonly object: ObjectRef;
  readonly relation: string;
  readonly maxDepth: number;
  readonly version: number;
  readonly outcome: CheckOutcome;
  readonly allowed: boolean;
}

/**
 * Consistency-token-enforced check cache mirroring `Warded.Eval.lookupCachedCheck`
 * and Lean obligations O12 (`versioned_cache_no_stale_read` and
 * `versioned_cache_invalidated_after_delete`).
 *
 * A cached verdict is returned ONLY when:
 *   entry.version >= minToken && entry.version === currentStoreVersion
 */
const encodeCacheKey = (
  modelId: string,
  userRaw: string,
  objectRaw: string,
  relation: string,
  maxDepth: number,
): string => JSON.stringify([modelId, userRaw, objectRaw, relation, maxDepth]);

export class CheckCache {
  private readonly byTenant = new Map<string, Map<string, CheckCacheEntry>>();
  private totalEntries = 0;

  constructor(private readonly maxEntries = 10_000) {}

  hasTenant(tenantId: string): boolean {
    const tMap = this.byTenant.get(tenantId);
    return tMap !== undefined && tMap.size > 0;
  }

  lookupRaw(
    tenantId: string,
    modelId: string,
    userRaw: string,
    objectRaw: string,
    relation: string,
    maxDepth: number,
    currentVersion: number,
    minToken = 0,
  ): CheckCacheEntry | undefined {
    const tMap = this.byTenant.get(tenantId);
    if (!tMap) return undefined;
    const key = encodeCacheKey(modelId, userRaw, objectRaw, relation, maxDepth);
    const entry = tMap.get(key);
    if (!entry) return undefined;
    if (entry.version < minToken || entry.version !== currentVersion) {
      tMap.delete(key);
      this.totalEntries--;
      return undefined;
    }
    return entry;
  }

  putRaw(
    userRaw: string,
    objectRaw: string,
    entry: CheckCacheEntry,
  ): void {
    let tMap = this.byTenant.get(entry.tenantId);
    if (!tMap) {
      tMap = new Map();
      this.byTenant.set(entry.tenantId, tMap);
    }
    const key = encodeCacheKey(entry.modelId, userRaw, objectRaw, entry.relation, entry.maxDepth);
    const existed = tMap.has(key);
    if (!existed && this.totalEntries >= this.maxEntries) {
      for (const [tid, m] of this.byTenant) {
        const oldest = m.keys().next().value;
        if (oldest !== undefined) {
          m.delete(oldest);
          this.totalEntries--;
          if (m.size === 0) this.byTenant.delete(tid);
          break;
        }
      }
    }
    tMap.set(key, entry);
    if (!existed) this.totalEntries++;
  }

  lookup(params: {
    readonly tenantId: string;
    readonly modelId: string;
    readonly user: UserRef;
    readonly object: ObjectRef;
    readonly relation: string;
    readonly maxDepth: number;
    readonly currentVersion: number;
    readonly minToken?: number;
  }): CheckCacheEntry | undefined {
    return this.lookupRaw(
      params.tenantId,
      params.modelId,
      formatUserRef(params.user),
      formatObjectRef(params.object),
      params.relation,
      params.maxDepth,
      params.currentVersion,
      params.minToken ?? 0,
    );
  }

  put(entry: CheckCacheEntry): void {
    this.putRaw(formatUserRef(entry.user), formatObjectRef(entry.object), entry);
  }

  invalidateTenant(tenantId: string): void {
    const tMap = this.byTenant.get(tenantId);
    if (tMap) {
      this.totalEntries -= tMap.size;
      this.byTenant.delete(tenantId);
    }
  }

  clear(): void {
    this.byTenant.clear();
    this.totalEntries = 0;
  }
}
