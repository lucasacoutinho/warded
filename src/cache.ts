import { formatObjectRef, formatUserRef, type CheckOutcome, type ObjectRef, type UserRef } from "./types.ts";

/**
 * Instants, in nanoseconds, at which a cached result holds: `from <= now < until`. An earlier clock
 * misses too, so a node whose clock lags cannot extend a grant (Lean O19).
 */
export interface ClockWindow {
  readonly from: bigint;
  readonly until?: bigint;
}

/**
 * Cache identity of a request context. `clock` is set when one key is covered by a window instead
 * of being part of `key`.
 */
export interface ContextCacheKey {
  readonly key: string;
  readonly clock?: { readonly param: string; readonly now: bigint };
}

export const NO_CONTEXT_KEY: ContextCacheKey = { key: "" };

const inWindow = (window: ClockWindow | undefined, clock: ContextCacheKey["clock"]): boolean =>
  window === undefined ||
  (clock !== undefined &&
    window.from <= clock.now &&
    (window.until === undefined || clock.now < window.until));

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
  readonly window?: ClockWindow;
}

export interface ListObjectsCacheEntry {
  readonly version: number;
  readonly window?: ClockWindow;
  readonly objects: readonly ObjectRef[];
}

const MAX_CACHE_CONTEXT_KEY_LEN = 1024;

const encodeContextValue = (
  value: unknown,
  depth: number,
  budget: { remaining: number },
): string | undefined => {
  if (value === undefined) {
    budget.remaining -= 1;
    return budget.remaining >= 0 ? "u" : undefined;
  }
  if (value === null) {
    budget.remaining -= 1;
    return budget.remaining >= 0 ? "n" : undefined;
  }
  const t = typeof value;
  if (t === "boolean") {
    budget.remaining -= 2;
    return budget.remaining >= 0 ? (value ? "b1" : "b0") : undefined;
  }
  if (t === "number") {
    if (!Number.isFinite(value as number)) return undefined;
    const s = (value as number) === 0 ? "0" : String(value);
    budget.remaining -= s.length + 2;
    return budget.remaining >= 0 ? `f${s};` : undefined;
  }
  if (t === "string") {
    const str = value as string;
    if (str.length > 256) return undefined;
    const prefix = `s${str.length}:`;
    budget.remaining -= prefix.length + str.length;
    return budget.remaining >= 0 ? `${prefix}${str}` : undefined;
  }
  if (t !== "object") return undefined;
  if (value instanceof Date) {
    const ms = value.getTime();
    if (!Number.isFinite(ms)) return undefined;
    const s = `d${ms};`;
    budget.remaining -= s.length;
    return budget.remaining >= 0 ? s : undefined;
  }
  if (depth >= 2) return undefined;
  if (Array.isArray(value)) {
    if (value.length > 32) return undefined;
    let out = `a${value.length}[`;
    budget.remaining -= out.length + 1;
    if (budget.remaining < 0) return undefined;
    for (let i = 0; i < value.length; i++) {
      const part = encodeContextValue(value[i], depth + 1, budget);
      if (part === undefined) return undefined;
      out += part;
    }
    return `${out}]`;
  }
  const proto = Object.getPrototypeOf(value);
  if (proto !== Object.prototype && proto !== null) return undefined;
  if (Object.getOwnPropertySymbols(value).length > 0) return undefined;
  const keys = Object.keys(value as Record<string, unknown>);
  if (keys.length > 16) return undefined;
  keys.sort();
  let out = `o${keys.length}{`;
  budget.remaining -= out.length + 1;
  if (budget.remaining < 0) return undefined;
  const rec = value as Record<string, unknown>;
  for (let i = 0; i < keys.length; i++) {
    const k = keys[i]!;
    if (k.length > 128) return undefined;
    const kPart = `s${k.length}:${k}`;
    budget.remaining -= kPart.length;
    if (budget.remaining < 0) return undefined;
    const vPart = encodeContextValue(rec[k], depth + 1, budget);
    if (vPart === undefined) return undefined;
    out += kPart + vPart;
  }
  return `${out}}`;
};

const frozenContextKeyCache = new WeakMap<
  Readonly<Record<string, unknown>>,
  { keys: readonly string[]; value: string | undefined }
>();

/**
 * Deterministically encode only the statically reachable context keys for a relation
 * into a collision-free prefix-free string. Returns `undefined` when any reachable
 * value is uncacheable (e.g. non-finite number, deep/large object, symbol, or class instance).
 */
export const encodeReachableContextKey = (
  reachableKeys: readonly string[],
  context?: Readonly<Record<string, unknown>>,
): string | undefined => {
  if (reachableKeys.length === 0 || context === undefined) return "";
  const isFrozen = Object.isFrozen(context);
  if (isFrozen) {
    const cached = frozenContextKeyCache.get(context);
    if (cached !== undefined && cached.keys === reachableKeys) {
      return cached.value;
    }
  }
  let anyPresent = false;
  for (let i = 0; i < reachableKeys.length; i++) {
    const k = reachableKeys[i]!;
    if (Object.hasOwn(context, k) && context[k] !== undefined) {
      anyPresent = true;
      break;
    }
  }
  if (!anyPresent) {
    if (isFrozen) frozenContextKeyCache.set(context, { keys: reachableKeys, value: "" });
    return "";
  }
  const budget = { remaining: MAX_CACHE_CONTEXT_KEY_LEN };
  let out = "";
  for (let i = 0; i < reachableKeys.length; i++) {
    const k = reachableKeys[i]!;
    const raw = Object.hasOwn(context, k) ? context[k] : undefined;
    const part = encodeContextValue(raw, 0, budget);
    if (part === undefined) {
      if (isFrozen) frozenContextKeyCache.set(context, { keys: reachableKeys, value: undefined });
      return undefined;
    }
    out += part;
  }
  if (isFrozen) frozenContextKeyCache.set(context, { keys: reachableKeys, value: out });
  return out;
};

const encodeCacheKey = (
  modelId: string,
  userRaw: string,
  objectRaw: string,
  relation: string,
  maxDepth: number,
  contextKey: string,
): string =>
  contextKey.length === 0
    ? `${modelId.length}:${modelId}\0${userRaw}\0${objectRaw}\0${relation}\0${maxDepth}`
    : `${modelId.length}:${modelId}\0${userRaw}\0${objectRaw}\0${relation}\0${maxDepth}\0${contextKey}`;

const encodeListKey = (
  modelId: string,
  userRaw: string,
  targetType: string,
  relation: string,
  maxDepth: number,
  contextKey: string,
): string =>
  contextKey.length === 0
    ? `${modelId.length}:${modelId}\0${userRaw}\0${targetType}\0${relation}\0${maxDepth}`
    : `${modelId.length}:${modelId}\0${userRaw}\0${targetType}\0${relation}\0${maxDepth}\0${contextKey}`;

/**
 * Consistency-token-enforced check & listObjects cache mirroring `Warded.Eval.lookupCachedCheck`
 * and Lean obligations O12 (`versioned_cache_no_stale_read` and
 * `versioned_cache_invalidated_after_delete`).
 *
 * A cached verdict is returned ONLY when:
 *   entry.version >= minToken && entry.version === currentStoreVersion
 * and, for an entry with a time window, only when the request clock lies inside it.
 */
export class CheckCache {
  private readonly byTenant = new Map<string, Map<string, CheckCacheEntry>>();
  private totalEntries = 0;
  private readonly listByTenant = new Map<string, Map<string, ListObjectsCacheEntry>>();
  private totalListEntries = 0;
  private readonly maxListEntries: number;

  constructor(private readonly maxEntries = 10_000) {
    this.maxListEntries = Math.max(256, Math.floor(maxEntries / 8));
  }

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
    contextKey = "",
    clock?: ContextCacheKey["clock"],
  ): CheckCacheEntry | undefined {
    const tMap = this.byTenant.get(tenantId);
    if (!tMap) return undefined;
    const key = encodeCacheKey(modelId, userRaw, objectRaw, relation, maxDepth, contextKey);
    const entry = tMap.get(key);
    if (!entry) return undefined;
    if (entry.version < minToken || entry.version !== currentVersion) {
      tMap.delete(key);
      this.totalEntries--;
      return undefined;
    }
    return inWindow(entry.window, clock) ? entry : undefined;
  }

  putRaw(userRaw: string, objectRaw: string, entry: CheckCacheEntry, contextKey = ""): void {
    let tMap = this.byTenant.get(entry.tenantId);
    if (!tMap) {
      tMap = new Map();
      this.byTenant.set(entry.tenantId, tMap);
    }
    const key = encodeCacheKey(entry.modelId, userRaw, objectRaw, entry.relation, entry.maxDepth, contextKey);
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

  lookupListObjects(
    tenantId: string,
    modelId: string,
    userRaw: string,
    targetType: string,
    relation: string,
    maxDepth: number,
    currentVersion: number,
    minToken = 0,
    contextKey = "",
    clock?: ContextCacheKey["clock"],
  ): readonly ObjectRef[] | undefined {
    const tMap = this.listByTenant.get(tenantId);
    if (!tMap) return undefined;
    const key = encodeListKey(modelId, userRaw, targetType, relation, maxDepth, contextKey);
    const entry = tMap.get(key);
    if (!entry) return undefined;
    if (entry.version < minToken || entry.version !== currentVersion) {
      tMap.delete(key);
      this.totalListEntries--;
      return undefined;
    }
    return inWindow(entry.window, clock) ? entry.objects : undefined;
  }

  putListObjects(
    tenantId: string,
    modelId: string,
    userRaw: string,
    targetType: string,
    relation: string,
    maxDepth: number,
    version: number,
    objects: readonly ObjectRef[],
    contextKey = "",
    window?: ClockWindow,
  ): void {
    let tMap = this.listByTenant.get(tenantId);
    if (!tMap) {
      tMap = new Map();
      this.listByTenant.set(tenantId, tMap);
    }
    const key = encodeListKey(modelId, userRaw, targetType, relation, maxDepth, contextKey);
    const existed = tMap.has(key);
    if (!existed && this.totalListEntries >= this.maxListEntries) {
      for (const [tid, m] of this.listByTenant) {
        const oldest = m.keys().next().value;
        if (oldest !== undefined) {
          m.delete(oldest);
          this.totalListEntries--;
          if (m.size === 0) this.listByTenant.delete(tid);
          break;
        }
      }
    }
    tMap.set(key, { version, objects, ...(window !== undefined ? { window } : {}) });
    if (!existed) this.totalListEntries++;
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
    readonly contextKey?: string;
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
      params.contextKey ?? "",
    );
  }

  put(entry: CheckCacheEntry, contextKey = ""): void {
    this.putRaw(formatUserRef(entry.user), formatObjectRef(entry.object), entry, contextKey);
  }

  invalidateTenant(tenantId: string): void {
    const tMap = this.byTenant.get(tenantId);
    if (tMap) {
      this.totalEntries -= tMap.size;
      this.byTenant.delete(tenantId);
    }
    const lMap = this.listByTenant.get(tenantId);
    if (lMap) {
      this.totalListEntries -= lMap.size;
      this.listByTenant.delete(tenantId);
    }
  }

  clear(): void {
    this.byTenant.clear();
    this.totalEntries = 0;
    this.listByTenant.clear();
    this.totalListEntries = 0;
  }
}
