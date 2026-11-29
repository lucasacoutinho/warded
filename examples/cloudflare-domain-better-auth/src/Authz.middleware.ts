import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as RpcMiddleware from "effect/rpc/RpcMiddleware";
import { notebook, organization, role, user } from "./Authz.schema.ts";
import { NotesAuthz } from "./Authz.ts";
import { CurrentUser, PERSONAL_TENANT } from "./CurrentUser.context.ts";
import { Forbidden } from "./Forbidden.rejection.ts";

/**
 * RPC middleware enforcing Warded ReBAC checks before commands execute and
 * committing linearizable Warded tuple updates once domain events succeed.
 *
 * Declared before {@link Session} in `middleware: [NotebookAuthz, Session]` so
 * {@link Session} wraps outside it and provides {@link CurrentUser}.
 */
export class NotebookAuthz extends RpcMiddleware.Service<
  NotebookAuthz,
  { requires: CurrentUser }
>()("Notes/NotebookAuthz", { error: Forbidden }) {}

interface CommandPayload {
  readonly target?: string;
  readonly input?: Record<string, unknown>;
}

const getTarget = (payload: unknown): string =>
  typeof payload === "object" && payload !== null && "target" in payload
    ? String((payload as CommandPayload).target ?? "")
    : "";

const getInput = (payload: unknown): Record<string, unknown> =>
  typeof payload === "object" && payload !== null && "input" in payload
    ? ((payload as CommandPayload).input ?? {})
    : {};

export const NotebookAuthzLive = Layer.effect(
  NotebookAuthz,
  Effect.gen(function* () {
    const authz = yield* NotesAuthz;

    return (effect, { rpc, payload }) =>
      Effect.gen(function* () {
        const actor = yield* CurrentUser;
        const tenant = authz.tenant(actor.tenantId);
        const targetId = getTarget(payload);
        const input = getInput(payload);

        if (rpc._tag === "CreateNotebook") {
          const result = yield* effect;
          yield* tenant
            .grant(
              notebook(targetId).owner.grant(user(actor.userId)),
              ...(actor.tenantId !== PERSONAL_TENANT
                ? [notebook(targetId).organization.grant(organization(actor.tenantId))]
                : []),
            )
            .pipe(Effect.orDie);
          return result;
        }

        if (rpc._tag === "WriteNote") {
          const allowed = yield* tenant
            .can(user(actor.userId), notebook(targetId).editor)
            .pipe(Effect.orDie);
          if (!allowed) return yield* new Forbidden();
          return yield* effect;
        }

        if (rpc._tag === "ShareNotebook") {
          const allowed = yield* tenant
            .can(user(actor.userId), notebook(targetId).owner)
            .pipe(Effect.orDie);
          if (!allowed) return yield* new Forbidden();

          const result = yield* effect;

          const subjectKind = input.subjectKind as "user" | "role";
          const subjectId = String(input.subjectId ?? "");
          const relation = input.relation as "viewer" | "editor" | "blocked";
          const action = input.action as "grant" | "revoke";
          const nb = notebook(targetId);

          if (relation === "blocked") {
            if (subjectKind !== "user") return yield* new Forbidden();
            yield* (action === "grant"
              ? tenant.grant(nb.blocked.grant(user(subjectId)))
              : tenant.revoke(nb.blocked.revoke(user(subjectId)))
            ).pipe(Effect.orDie);
          } else {
            const subject =
              subjectKind === "role" ? role(subjectId).assignee : user(subjectId);
            if (relation === "editor") {
              yield* (action === "grant"
                ? tenant.grant(nb.editor.grant(subject))
                : tenant.revoke(nb.editor.revoke(subject))
              ).pipe(Effect.orDie);
            } else {
              yield* (action === "grant"
                ? tenant.grant(nb.viewer.grant(subject))
                : tenant.revoke(nb.viewer.revoke(subject))
              ).pipe(Effect.orDie);
            }
          }

          return result;
        }

        if (rpc._tag === "AssignRoleMember") {
          if (actor.tenantId !== PERSONAL_TENANT) {
            const isAdmin = yield* tenant
              .can(user(actor.userId), organization(actor.tenantId).admin)
              .pipe(Effect.orDie);
            if (!isAdmin) return yield* new Forbidden();
          }

          const result = yield* effect;
          const targetUserId = String(input.userId ?? "");
          const action = input.action as "grant" | "revoke";

          yield* (action === "grant"
            ? tenant.grant(role(targetId).assignee.grant(user(targetUserId)))
            : tenant.revoke(role(targetId).assignee.revoke(user(targetUserId)))
          ).pipe(Effect.orDie);

          return result;
        }

        return yield* effect;
      });
  }),
);
