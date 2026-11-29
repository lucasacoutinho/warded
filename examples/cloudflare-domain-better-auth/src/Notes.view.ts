import * as Domain from "@alchemy.run/domain";
import * as Effect from "effect/Effect";
import * as Schema from "effect/Schema";
import { notebook, user } from "./Authz.schema.ts";
import { NotesAuthz } from "./Authz.ts";
import { CurrentUser } from "./CurrentUser.context.ts";
import { Forbidden } from "./Forbidden.rejection.ts";
import { Notebook } from "./Notebook.aggregate.ts";
import { Session } from "./Session.middleware.ts";

export const NoteEntry = Schema.Struct({
  text: Schema.String,
  author: Schema.String,
});
export type NoteEntry = typeof NoteEntry.Type;

/**
 * The notes in a notebook. Readers are checked against Warded's `viewer`
 * relation (direct grant, editor, owner, org member, team, or custom role,
 * excluding `blocked` users) on every get and live watch update.
 */
export class Notes extends Domain.View("Notes", {
  from: [Notebook],
  key: Notebook,
  middleware: [Session],
  rejects: [Forbidden],
  state: Schema.Struct({
    title: Schema.String,
    notes: Schema.Array(NoteEntry),
  }),
  initial: { title: "", notes: [] },
  evolve: {
    NotebookCreated: (v, e) => ({ ...v, title: e.title }),
    NoteWritten: (v, e) => ({ ...v, notes: [...v.notes, { text: e.text, author: e.author }] }),
    NotebookShared: (v) => v,
  },
}) {}

/** Resolve Warded once at Layer construction; authorize every read and watch. */
export const NotesLive = Notes.toLayer(
  Effect.gen(function* () {
    const authz = yield* NotesAuthz;
    return Effect.fn(function* (request) {
      const actor = yield* CurrentUser;
      const allowed = yield* authz
        .tenant(actor.tenantId)
        .can(user(actor.userId), notebook(request.key.id).viewer)
        .pipe(Effect.orDie);
      if (!allowed) return yield* new Forbidden();
    });
  }),
);
