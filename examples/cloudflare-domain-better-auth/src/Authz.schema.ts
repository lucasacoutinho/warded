import { Schema } from "@lucasacoutinho/warded";
import { betterAuthSchema } from "@lucasacoutinho/warded/better-auth/client";

/**
 * Shared authorization schema extending Better Auth's organization, team, and
 * group types with collaborative notebooks and dynamic custom workspace roles.
 *
 * Imported on both the Worker (via `Warded.forSchema`) and the browser
 * (via `wardedClient(NotesAuthzSchema)`) so every permission check is checked
 * at compile time.
 */
export const NotesAuthzSchema = Schema.extend(betterAuthSchema, {
  types: {
    role: {
      assignee: Schema.direct("user", "team#member"),
    },
    notebook: {
      organization: Schema.direct("organization"),
      owner: Schema.direct("user"),
      blocked: Schema.direct("user"),
      editor: Schema.direct("user", "team#member", "role#assignee")
        .or("owner")
        .or(Schema.from("organization", "admin"))
        .butNot("blocked"),
      viewer: Schema.direct("user", "user:*", "team#member", "role#assignee")
        .or("editor")
        .or(Schema.from("organization", "member"))
        .butNot("blocked"),
    },
  },
});

export const { user, organization, team, role, notebook } = NotesAuthzSchema.entities;
