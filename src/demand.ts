import {
  bucketFromTuples,
  compileModel,
  EMPTY_TUPLES,
  getCompiledRelation,
  LazyTupleIndex,
  userRestrictionShapeKey,
  type CompiledModel,
  type ObjectRelationBucket,
  type ReverseScope,
} from "./eval.ts";
import type { TupleRead } from "./store.ts";
import { formatUserRef, type AuthModel, type ObjectRef, type Tuple, type UserRef } from "./types.ts";

/** Thrown by `checkpoint` to abandon an evaluation whose reads are still pending. */
const READS_PENDING = Symbol("warded.demand.readsPending");

const bucketKey = (o: ObjectRef, r: string): string => `${o.typeName}:${o.id}#${r}`;

/**
 * Tuple index filled by the evaluations that use it. Each lookup is answered from the tuples read
 * so far or recorded as a pending read; `evaluateOnDemand` fetches the pending reads of one round
 * together and evaluates again until nothing is missing.
 */
export class DemandTupleIndex extends LazyTupleIndex {
  private readonly cm: CompiledModel;
  private readonly points = new Map<string, Tuple>();
  /** `user\0type#relation` ranges whose points are all known, from a point or a reverse read. */
  private readonly knownPoints = new Set<string>();
  private readonly usersets = new Map<string, readonly Tuple[]>();
  private readonly whole = new Map<string, readonly Tuple[]>();
  private readonly byUser = new Map<string, readonly Tuple[]>();
  private readonly existing = new Map<string, boolean>();
  private readonly mentioned = new Set<string>();
  private readonly buckets = new Map<string, ObjectRelationBucket | undefined>();
  private pending = new Map<string, TupleRead>();

  /** `wholeBucketsOnly` serves stores that can only read a full `(object, relation)` bucket. */
  constructor(
    model: AuthModel,
    private readonly wholeBucketsOnly = false,
  ) {
    super();
    this.cm = compileModel(model);
  }

  get pendingCount(): number {
    return this.pending.size;
  }

  takePending(): readonly TupleRead[] {
    if (this.pending.size === 0) return [];
    const reads = [...this.pending.values()];
    this.pending = new Map();
    return reads;
  }

  absorb(reads: readonly TupleRead[], results: readonly (readonly Tuple[])[]): void {
    for (let i = 0; i < reads.length; i++) {
      const read = reads[i]!;
      const tuples = results[i] ?? EMPTY_TUPLES;
      for (const t of tuples) this.mention(t);
      switch (read.kind) {
        case "tuple":
          this.knownPoints.add(`${read.user}\0${bucketKey(read.object, read.relation)}`);
          for (const t of tuples) this.points.set(`${read.user}\0${bucketKey(t.object, t.relation)}`, t);
          break;
        case "usersets":
          this.usersets.set(bucketKey(read.object, read.relation), tuples);
          break;
        case "bucket":
          this.whole.set(bucketKey(read.object, read.relation), tuples);
          break;
        case "user": {
          this.byUser.set(`${read.user}\0${scopeKey(read.on)}`, tuples);
          for (const on of read.on) this.knownPoints.add(`${read.user}\0${on.objectType}#${on.relation}`);
          for (const t of tuples) this.points.set(`${read.user}\0${bucketKey(t.object, t.relation)}`, t);
          break;
        }
        case "mentions":
          this.existing.set(`${read.object.typeName}:${read.object.id}`, tuples.length > 0);
          break;
      }
    }
  }

  private mention(t: Tuple): void {
    this.mentioned.add(`${t.object.typeName}:${t.object.id}`);
    if (t.user.kind === "direct") this.mentioned.add(`${t.user.ref.typeName}:${t.user.ref.id}`);
    else if (t.user.kind === "userset") {
      this.mentioned.add(`${t.user.object.typeName}:${t.user.object.id}`);
    }
  }

  private want(key: string, read: TupleRead): void {
    if (!this.pending.has(key)) this.pending.set(key, read);
  }

  /** The user's tuple, `null` when it does not exist, `undefined` when it has to be read. */
  private point(o: ObjectRef, r: string, user: string): Tuple | null | undefined {
    const at = bucketKey(o, r);
    const found = this.points.get(`${user}\0${at}`);
    if (found) return found;
    if (
      this.knownPoints.has(`${user}\0${at}`) ||
      this.knownPoints.has(`${user}\0${o.typeName}#${r}`)
    ) {
      return null;
    }
    this.want(`t\0${user}\0${at}`, { kind: "tuple", object: o, relation: r, user });
    return undefined;
  }

  directBucket(o: ObjectRef, r: string, u: UserRef): ObjectRelationBucket | undefined {
    const at = bucketKey(o, r);
    if (this.wholeBucketsOnly || this.whole.has(at)) return this.wholeBucket(o, r);
    const rel = getCompiledRelation(this.cm, o.typeName, r);
    if (!rel) return undefined;

    const user = formatUserRef(u);
    const cacheKey = `${user}\0${at}`;
    if (this.buckets.has(cacheKey)) return this.buckets.get(cacheKey);

    const usersetsAllowed = rel.def.directRestrictions.some((d) => d.kind === "userset");
    let usersets: readonly Tuple[] | undefined = EMPTY_TUPLES;
    if (usersetsAllowed) {
      usersets = this.usersets.get(at);
      if (usersets === undefined) this.want(`s\0${at}`, { kind: "usersets", object: o, relation: r });
    }
    // The userset read already covers a userset subject.
    const exact =
      rel.allowedShapes.has(userRestrictionShapeKey(u)) && !(u.kind === "userset" && usersetsAllowed)
        ? this.point(o, r, user)
        : null;
    const wildcard =
      u.kind === "direct" && rel.allowedShapes.has(`w:${u.ref.typeName}`)
        ? this.point(o, r, `${u.ref.typeName}:*`)
        : null;
    if (usersets === undefined || exact === undefined || wildcard === undefined) return undefined;

    let bucket: ObjectRelationBucket | undefined;
    if (exact === null && wildcard === null) {
      const sharedKey = `\0${at}`;
      if (!this.buckets.has(sharedKey)) this.buckets.set(sharedKey, bucketFromTuples(usersets));
      bucket = this.buckets.get(sharedKey);
    } else {
      const tuples = [...usersets];
      if (exact) tuples.push(exact);
      if (wildcard) tuples.push(wildcard);
      bucket = bucketFromTuples(tuples);
    }
    this.buckets.set(cacheKey, bucket);
    return bucket;
  }

  wholeBucket(o: ObjectRef, r: string): ObjectRelationBucket | undefined {
    const at = bucketKey(o, r);
    const cacheKey = `*\0${at}`;
    if (this.buckets.has(cacheKey)) return this.buckets.get(cacheKey);
    const tuples = this.whole.get(at);
    if (tuples === undefined) {
      this.want(`b\0${at}`, { kind: "bucket", object: o, relation: r });
      return undefined;
    }
    const bucket = bucketFromTuples(tuples);
    this.buckets.set(cacheKey, bucket);
    return bucket;
  }

  getTuples(o: ObjectRef, r: string): readonly Tuple[] {
    return this.wholeBucket(o, r)?.all ?? EMPTY_TUPLES;
  }

  tuplesOfUser(uKey: string, scope: ReverseScope): readonly Tuple[] {
    if (scope.pairs.length === 0) return EMPTY_TUPLES;
    const key = `${uKey}\0${scope.key}`;
    const tuples = this.byUser.get(key);
    if (tuples !== undefined) return tuples;
    this.want(`u\0${key}`, { kind: "user", user: uKey, on: scope.pairs });
    return EMPTY_TUPLES;
  }

  objectExists(ref: ObjectRef): boolean {
    const key = `${ref.typeName}:${ref.id}`;
    if (this.mentioned.has(key)) return true;
    const known = this.existing.get(key);
    if (known !== undefined) return known;
    this.want(`o\0${key}`, {
      kind: "mentions",
      object: ref,
      usersetRelations: [...(this.cm.relations.get(ref.typeName)?.keys() ?? [])],
    });
    return false;
  }

  hasObject(ref: ObjectRef): boolean {
    return this.mentioned.has(`${ref.typeName}:${ref.id}`);
  }

  checkpoint(): void {
    if (this.pending.size > 0) throw READS_PENDING;
  }
}

const scopeKey = (pairs: ReverseScope["pairs"]): string =>
  pairs.map((p) => `${p.objectType}#${p.relation}`).join(",");

/**
 * Run `evaluate` until it needs nothing that has not been read. A result or an error from a run with
 * pending reads is discarded, so only a run that saw every tuple it asked for decides the outcome.
 */
export function* evaluateOnDemand<A>(
  index: DemandTupleIndex,
  read: (reads: readonly TupleRead[]) => Generator<unknown, readonly (readonly Tuple[])[], unknown>,
  evaluate: (index: DemandTupleIndex) => A,
): Generator<unknown, A, unknown> {
  for (;;) {
    let result: { readonly value: A } | { readonly error: unknown };
    try {
      result = { value: evaluate(index) };
    } catch (error) {
      result = { error };
    }
    const reads = index.takePending();
    if (reads.length === 0) {
      if ("error" in result) throw result.error;
      return result.value;
    }
    index.absorb(reads, yield* read(reads));
  }
}
