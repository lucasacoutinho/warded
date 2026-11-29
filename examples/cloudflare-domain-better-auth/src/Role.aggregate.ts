import * as Domain from "@alchemy.run/domain";
import * as Effect from "effect/Effect";
import * as Schema from "effect/Schema";
import { CurrentUser } from "./CurrentUser.context.ts";
import { AssignRoleMember, RoleMemberChanged } from "./Notebook.commands.ts";
import { RoleId } from "./Role.id.ts";

/** Dynamic custom workspace role aggregate (backed by Warded `role#assignee` tuples). */
export class WorkspaceRole extends Domain.Aggregate("WorkspaceRole", {
  id: RoleId,
  state: Schema.Struct({ memberCount: Schema.Int }),
  initial: { memberCount: 0 },
  commands: [AssignRoleMember],
  decide: {
    AssignRoleMember: Effect.fn(function* (_, cmd) {
      const actor = yield* CurrentUser;
      return [
        new RoleMemberChanged({
          userId: cmd.userId,
          action: cmd.action,
          actorId: actor.userId,
        }),
      ];
    }),
  },
  evolve: {
    RoleMemberChanged: (s, e) => ({
      memberCount: Math.max(0, s.memberCount + (e.action === "grant" ? 1 : -1)),
    }),
  },
}) {}
