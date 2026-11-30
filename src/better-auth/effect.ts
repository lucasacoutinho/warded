// Native Effect v4 Better Auth integration helpers (`@lucasacoutinho/warded/better-auth/effect`).

import * as Cause from "effect/Cause";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import type { WardedServiceShape } from "../effect/index.ts";
import { WardedValidationError } from "../errors.ts";
import type { ReadRequest, WriteRequest } from "../runtime.ts";
import { isWardedSchema } from "../schema.ts";
import type { TupleMutationBatch } from "../store.ts";
import {
  formatObjectRef,
  formatUserRef,
  normalizeTuple,
  type AuthModel,
  type Tuple,
  type TupleInput,
} from "../types.ts";
import {
  betterAuthSchema,
  mapBetterAuthEventToDelta,
  resolveMappingConfig,
  type BetterAuthOrgEvent,
  type RoleMappingOptions,
} from "./mapping.ts";
import {
  dedupeTupleInputs,
  isConditionConflict,
  type WardedAdapterOptions,
  type WardedBetterAuthOptions,
} from "./plugin.ts";

const runUnwrapped = async <A, E>(effect: Effect.Effect<A, E>): Promise<A> => {
  const exit = await Effect.runPromiseExit(effect);
  if (Exit.isSuccess(exit)) return exit.value;
  throw Cause.squash(exit.cause);
};

export const createEffectWardedSync =
  (service: WardedServiceShape) =>
  (request: WriteRequest): Promise<{ readonly consistencyToken: number }> =>
    runUnwrapped(service.write(request));

export const createEffectWardedAdapter = (
  service: WardedServiceShape,
  options?: WardedAdapterOptions,
): WardedBetterAuthOptions => {
  const rawDefault = options?.defaultModel ?? betterAuthSchema.model;
  const defaultModel: string | AuthModel = isWardedSchema(rawDefault)
    ? rawDefault.model
    : rawDefault;
  const ensuredTenants = new Set<string>();
  return {
    ...options,
    writeTuples: (req) => runUnwrapped(service.write(req)),
    readTuples: (req) => runUnwrapped(service.read(req)),
    check: (req) => runUnwrapped(service.check(req)),
    batchCheck: (req) => runUnwrapped(service.batchCheck(req)),
    listObjects: (req) => runUnwrapped(service.listObjects(req)),
    ensureModel: async (tenantId) => {
      if (ensuredTenants.has(tenantId)) return;
      const existing = await runUnwrapped(service.getModel(tenantId));
      if (!existing) {
        await runUnwrapped(service.writeAuthorizationModel(tenantId, defaultModel));
      }
      ensuredTenants.add(tenantId);
    },
  };
};

const readAllMatchingTuplesEffect = <E, R>(
  readTuplesInTx: (
    request: ReadRequest,
  ) => Effect.Effect<{ readonly tuples: readonly Tuple[]; readonly continuationToken?: string }, E, R>,
  baseReq: Omit<ReadRequest, "continuationToken" | "pageSize">,
): Effect.Effect<
  Array<{ readonly user: string; readonly relation: string; readonly object: string }>,
  E,
  R
> =>
  Effect.gen(function* () {
    const out: Array<{ readonly user: string; readonly relation: string; readonly object: string }> = [];
    let token: string | undefined;
    do {
      const page = yield* readTuplesInTx({
        ...baseReq,
        pageSize: 200,
        ...(token !== undefined ? { continuationToken: token } : {}),
      });
      for (const t of page.tuples) {
        out.push({
          user: formatUserRef(t.user),
          relation: t.relation,
          object: formatObjectRef(t.object),
        });
      }
      token = page.continuationToken;
    } while (token !== undefined);
    return out;
  });

const readEntityCascadeDeletesEffect = <E, R>(
  readTuplesInTx: (
    request: ReadRequest,
  ) => Effect.Effect<{ readonly tuples: readonly Tuple[]; readonly continuationToken?: string }, E, R>,
  tenantId: string,
  entityRef: string,
  memberRelation: string,
): Effect.Effect<TupleInput[], E, R> =>
  Effect.gen(function* () {
    const onEntity = yield* readAllMatchingTuplesEffect(readTuplesInTx, {
      tenantId,
      object: entityRef,
    });
    const viaMembers = yield* readAllMatchingTuplesEffect(readTuplesInTx, {
      tenantId,
      user: `${entityRef}#${memberRelation}`,
    });
    return [...onEntity, ...viaMembers];
  });

/**
 * Transactional Effect sync for Better Auth & SCIM lifecycle events inside a Postgres transaction.
 * Defaults reader error/requirement channels to `ERead = E, RRead = R` so callers passing
 * explicit `<E, R>` type arguments get matching reader channels automatically.
 */
export const syncBetterAuthEventInTxEffect = <E, R, ERead = E, RRead = R>(
  event: BetterAuthOrgEvent,
  mutateInTx: (
    tenantId: string,
    batch: TupleMutationBatch,
  ) => Effect.Effect<{ readonly version: number }, E, R>,
  options?: RoleMappingOptions & {
    readonly resolveTenantId?: (organizationId: string) => string;
    readonly readTuplesInTx?: (
      request: ReadRequest,
    ) => Effect.Effect<{ readonly tuples: readonly Tuple[]; readonly continuationToken?: string }, ERead, RRead>;
  },
): Effect.Effect<
  { readonly consistencyToken: number } | undefined,
  E | ERead | WardedValidationError,
  R | RRead
> =>
  Effect.gen(function* () {
    if (event.kind === "organizationDeleted") {
      return yield* Effect.fail(
        new WardedValidationError({
          code: 2000,
          message:
            "organizationDeleted requires tenant/child tuple enumeration and cannot be applied via static syncBetterAuthEventInTxEffect; use syncBetterAuthEvent or purge the tenant in-transaction",
        }),
      );
    }
    const delta = mapBetterAuthEventToDelta(event, options);
    let rawDeletes: readonly TupleInput[] = delta.deletes;
    if (event.kind === "teamDeleted" || event.kind === "scimGroupDeleted") {
      if (!options?.readTuplesInTx) {
        return yield* Effect.fail(
          new WardedValidationError({
            code: 2000,
            message: `${event.kind} requires enumerating member tuples and #member userset grants; pass options.readTuplesInTx to revoke atomically inside the transaction, or use syncBetterAuthEvent with readTuples`,
          }),
        );
      }
      const cfg = resolveMappingConfig(options);
      const ref =
        event.kind === "teamDeleted"
          ? `${cfg.teamType}:${event.teamId}`
          : `${cfg.groupType}:${event.groupId}`;
      const memberRel =
        event.kind === "teamDeleted" ? cfg.teamMemberRelation : cfg.groupMemberRelation;
      const cascaded = yield* readEntityCascadeDeletesEffect(
        options.readTuplesInTx,
        delta.tenantId,
        ref,
        memberRel,
      );
      rawDeletes = dedupeTupleInputs([...delta.deletes, ...cascaded]);
    }
    if (delta.writes.length === 0 && rawDeletes.length === 0) {
      return undefined;
    }
    const writes: Tuple[] = [];
    for (const w of delta.writes) {
      const t = normalizeTuple(w);
      if (!t) {
        return yield* Effect.fail(
          new WardedValidationError({
            code: 2000,
            message: `Invalid write tuple: ${JSON.stringify(w)}`,
          }),
        );
      }
      writes.push(t);
    }
    const deletes: Tuple[] = [];
    for (const d of rawDeletes) {
      const t = normalizeTuple(d);
      if (!t) {
        return yield* Effect.fail(
          new WardedValidationError({
            code: 2000,
            message: `Invalid delete tuple: ${JSON.stringify(d)}`,
          }),
        );
      }
      deletes.push(t);
    }
    // See `writeKeepingRevocations` in `./plugin.ts`.
    const { version } = yield* mutateInTx(delta.tenantId, { writes, deletes }).pipe(
      Effect.tapError((err) =>
        deletes.length > 0 && isConditionConflict(err)
          ? mutateInTx(delta.tenantId, { deletes })
          : Effect.void,
      ),
    );
    return { consistencyToken: version };
  });

export const syncBetterAuthEventInTx = syncBetterAuthEventInTxEffect;
