import * as Domain from "@alchemy.run/domain";
import * as Schema from "effect/Schema";
import { UserId } from "./User.id.ts";

export const PERSONAL_TENANT = "personal";

/**
 * The signed-in actor behind a request, including the active Better Auth
 * organization (used as Warded's tenant id, defaulting to `"personal"`).
 */
export class CurrentUser extends Domain.RequestContext<CurrentUser>()(
  "Notes/CurrentUser",
  Schema.Struct({
    userId: UserId,
    name: Schema.String,
    tenantId: Schema.String,
  }),
) {}
