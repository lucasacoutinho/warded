import * as Schema from "effect/Schema";

/** A dynamic workspace custom role id. */
export const RoleId = Schema.String.pipe(Schema.brand("RoleId"));
export type RoleId = typeof RoleId.Type;
