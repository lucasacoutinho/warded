import * as Domain from "@alchemy.run/domain";
import * as Effect from "effect/Effect";
import * as Schema from "effect/Schema";
import { CurrentUser } from "./CurrentUser.context.ts";
import { NotebookAlreadyExists } from "./Forbidden.rejection.ts";
import {
  CreateNotebook,
  NotebookCreated,
  NotebookShared,
  NoteWritten,
  ShareNotebook,
  WriteNote,
} from "./Notebook.commands.ts";
import { NotebookId } from "./Notebook.id.ts";

/**
 * A collaborative notebook aggregate.
 *
 * `decide` stays pure (no external I/O): Warded authorization runs in
 * {@link NotebookAuthz} middleware before `decide` and in `NotesLive` on reads.
 */
export class Notebook extends Domain.Aggregate("Notebook", {
  id: NotebookId,
  state: Schema.Struct({
    created: Schema.Boolean,
    title: Schema.String,
    notes: Schema.Int,
  }),
  initial: { created: false, title: "", notes: 0 },
  commands: [CreateNotebook, WriteNote, ShareNotebook],
  decide: {
    CreateNotebook: Effect.fn(function* (state, cmd) {
      if (state.created) return yield* new NotebookAlreadyExists();
      const actor = yield* CurrentUser;
      return [
        new NotebookCreated({
          title: cmd.title,
          ownerId: actor.userId,
          tenantId: actor.tenantId,
        }),
      ];
    }),
    WriteNote: Effect.fn(function* (_, cmd) {
      const actor = yield* CurrentUser;
      return [new NoteWritten({ text: cmd.text, author: actor.name })];
    }),
    ShareNotebook: Effect.fn(function* (_, cmd) {
      const actor = yield* CurrentUser;
      return [
        new NotebookShared({
          subjectKind: cmd.subjectKind,
          subjectId: cmd.subjectId,
          relation: cmd.relation,
          action: cmd.action,
          actorId: actor.userId,
        }),
      ];
    }),
  },
  evolve: {
    NotebookCreated: (s, e) => ({ ...s, created: true, title: e.title }),
    NoteWritten: (s) => ({ ...s, notes: s.notes + 1 }),
    NotebookShared: (s) => s,
  },
}) {}
