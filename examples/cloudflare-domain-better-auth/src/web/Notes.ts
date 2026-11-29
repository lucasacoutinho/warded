import type * as Domain from "@alchemy.run/domain";
import * as Effect from "effect/Effect";
import * as Schema from "effect/Schema";
import * as Stream from "effect/Stream";
import { Command, Subscription, type Update } from "foldkit";
import type { Document, HtmlBuilder } from "foldkit/html";
import { defineMessageUnion } from "foldkit/message";
import { notebook } from "../Authz.schema.ts";
import { ShareAction, ShareRelation, ShareSubjectKind } from "../Notebook.commands.ts";
import { NotebookId } from "../Notebook.id.ts";
import { NoteEntry } from "../Notes.view.ts";
import { NotesApi } from "../NotesApi.api.ts";
import { UserId } from "../User.id.ts";
import { auth } from "./auth.ts";

type Notes = Domain.Api.ClientKey<"NotesApi">;

const User = Schema.Struct({ userId: UserId, name: Schema.String });

const Permissions = Schema.Struct({
  canEdit: Schema.Boolean,
  canShare: Schema.Boolean,
});

/** Who better-auth says is signed in when the page loads, or `null`. */
export const Flags = Schema.Struct({
  user: Schema.NullOr(User),
  notebookId: NotebookId,
});
export type Flags = typeof Flags.Type;

export const Model = Schema.Struct({
  user: Schema.NullOr(User),
  notebookId: NotebookId,
  title: Schema.String,
  draft: Schema.String,
  shareSubjectId: Schema.String,
  shareRelation: ShareRelation,
  notes: Schema.Array(NoteEntry),
  permissions: Permissions,
  error: Schema.NullOr(Schema.String),
});
export type Model = typeof Model.Type;

const Provider = Schema.Literals(["github", "google"]);

export const Message = defineMessageUnion({
  ClickedSignIn: { provider: Provider },
  ClickedSignOut: {},
  ClickedCreateNotebook: {},
  ChangedDraft: { text: Schema.String },
  SubmittedNote: {},
  ChangedShareSubjectId: { subjectId: Schema.String },
  ChangedShareRelation: { relation: ShareRelation },
  SubmittedShare: {},
  GotPermissions: { canEdit: Schema.Boolean, canShare: Schema.Boolean },
  Saved: {},
  Failed: { reason: Schema.String },
  GotNotes: { title: Schema.String, notes: Schema.Array(NoteEntry) },
});
export type Message = typeof Message.Type;

export const SignIn = Command.define("SignIn", {
  args: { provider: Provider },
  messages: [Message.Failed],
  execute: ({ provider }) =>
    Effect.promise(() => auth.signIn.social({ provider, callbackURL: "/" })).pipe(
      Effect.map((result) => Message.Failed({ reason: result.error?.message ?? "Redirecting" })),
    ),
});

export const SignOut = Command.define("SignOut", {
  args: {},
  messages: [Message.Failed],
  execute: () =>
    Effect.promise(() => auth.signOut()).pipe(
      Effect.flatMap(() => Effect.sync(() => location.reload())),
      Effect.as(Message.Failed({ reason: "Signing out" })),
    ),
});

export const CheckPermissions = Command.define("CheckPermissions", {
  args: { notebookId: NotebookId },
  messages: [Message.GotPermissions, Message.Failed],
  execute: ({ notebookId }) =>
    Effect.promise(() =>
      auth.authz.batchCan({
        canEdit: notebook(notebookId).editor,
        canShare: notebook(notebookId).owner,
      }),
    ).pipe(
      Effect.map((res) =>
        res.error
          ? Message.Failed({ reason: res.error.message ?? res.error.statusText })
          : Message.GotPermissions({
              canEdit: res.data.results.canEdit,
              canShare: res.data.results.canShare,
            }),
      ),
    ),
});

export const CreateNotebook = Command.define("CreateNotebook", {
  args: { notebookId: NotebookId, title: Schema.String },
  messages: [Message.Saved, Message.GotPermissions, Message.Failed],
  execute: ({ notebookId, title }) =>
    Effect.gen(function* () {
      const notes = yield* NotesApi.Client;
      yield* notes.CreateNotebook(notebookId, { title });
      return Message.GotPermissions({ canEdit: true, canShare: true });
    }).pipe(Effect.catch((error) => Effect.succeed(Message.Failed({ reason: error._tag })))),
});

export const WriteNote = Command.define("WriteNote", {
  args: { notebookId: NotebookId, text: Schema.String },
  messages: [Message.Saved, Message.Failed],
  execute: ({ notebookId, text }) =>
    Effect.gen(function* () {
      const notes = yield* NotesApi.Client;
      yield* notes.WriteNote(notebookId, { text });
      return Message.Saved();
    }).pipe(Effect.catch((error) => Effect.succeed(Message.Failed({ reason: error._tag })))),
});

export const ShareNotebook = Command.define("ShareNotebook", {
  args: {
    notebookId: NotebookId,
    subjectKind: ShareSubjectKind,
    subjectId: Schema.String,
    relation: ShareRelation,
    action: ShareAction,
  },
  messages: [Message.Saved, Message.Failed],
  execute: ({ notebookId, subjectKind, subjectId, relation, action }) =>
    Effect.gen(function* () {
      const notes = yield* NotesApi.Client;
      yield* notes.ShareNotebook(notebookId, { subjectKind, subjectId, relation, action });
      return Message.Saved();
    }).pipe(Effect.catch((error) => Effect.succeed(Message.Failed({ reason: error._tag })))),
});

export const update = (model: Model, message: Message): Update.Return<Model, Message, Notes> =>
  Message.match<Update.Return<Model, Message, Notes>>(message, {
    ClickedSignIn: ({ provider }) => ({ model, commands: [SignIn({ provider })] }),
    ClickedSignOut: () => ({ model, commands: [SignOut({})] }),
    ClickedCreateNotebook: () =>
      model.user === null
        ? { model }
        : {
            model: { ...model, error: null },
            commands: [
              CreateNotebook({
                notebookId: model.notebookId,
                title: `${model.user.name}'s Notebook`,
              }),
            ],
          },
    ChangedDraft: ({ text }) => ({ model: { ...model, draft: text } }),
    SubmittedNote: () =>
      model.user === null || !model.permissions.canEdit || model.draft.trim() === ""
        ? { model }
        : {
            model: { ...model, draft: "" },
            commands: [WriteNote({ notebookId: model.notebookId, text: model.draft })],
          },
    ChangedShareSubjectId: ({ subjectId }) => ({ model: { ...model, shareSubjectId: subjectId } }),
    ChangedShareRelation: ({ relation }) => ({ model: { ...model, shareRelation: relation } }),
    SubmittedShare: () =>
      model.user === null || !model.permissions.canShare || model.shareSubjectId.trim() === ""
        ? { model }
        : {
            model: { ...model, shareSubjectId: "" },
            commands: [
              ShareNotebook({
                notebookId: model.notebookId,
                subjectKind: "user",
                subjectId: model.shareSubjectId.trim(),
                relation: model.shareRelation,
                action: "grant",
              }),
            ],
          },
    GotPermissions: ({ canEdit, canShare }) => ({
      model: { ...model, permissions: { canEdit, canShare }, error: null },
    }),
    Saved: () => ({ model: { ...model, error: null } }),
    Failed: ({ reason }) => ({ model: { ...model, error: reason } }),
    GotNotes: ({ title, notes }) => ({ model: { ...model, title, notes } }),
  });

export const init = (flags: Flags): Update.Return<Model, Message, Notes> => ({
  model: {
    user: flags.user,
    notebookId: flags.notebookId,
    title: "",
    draft: "",
    shareSubjectId: "",
    shareRelation: "viewer",
    notes: [],
    permissions: { canEdit: false, canShare: false },
    error: null,
  },
  commands: flags.user === null ? [] : [CheckPermissions({ notebookId: flags.notebookId })],
});

export const subscriptions = Subscription.make<Model, Message, Notes>()((entry) => ({
  notes: entry(
    { signedIn: Schema.Boolean, notebookId: NotebookId },
    {
      modelToDependencies: (model) => ({
        signedIn: model.user !== null,
        notebookId: model.notebookId,
      }),
      dependenciesToStream: ({ signedIn, notebookId }) =>
        !signedIn
          ? Stream.empty
          : Stream.unwrap(
              Effect.gen(function* () {
                const notes = yield* NotesApi.Client;
                return notes.Notes.watch(notebookId);
              }),
            ).pipe(
              Stream.map(({ state }) =>
                Message.GotNotes({
                  title: state?.title ?? "",
                  notes: state?.notes ?? [],
                }),
              ),
              Stream.catch((error) => Stream.succeed(Message.Failed({ reason: error._tag }))),
            ),
    },
  ),
}));

export const view = (model: Model, h: HtmlBuilder<Message>): Document => ({
  title: model.title || "Warded Collaborative Notes",
  body:
    model.user === null
      ? h.div(
          [],
          [
            h.h1([], ["Warded Collaborative Notes"]),
            h.button(
              [h.OnClick(Message.ClickedSignIn({ provider: "github" }))],
              ["Sign in with GitHub"],
            ),
            h.button(
              [h.OnClick(Message.ClickedSignIn({ provider: "google" }))],
              ["Sign in with Google"],
            ),
            h.p([], [model.error ?? ""]),
          ],
        )
      : h.div(
          [],
          [
            h.h1([], [model.title || `Notebook: ${model.notebookId}`]),
            h.p([], [`Signed in as ${model.user.name} (${model.user.userId})`]),
            ...(model.title === ""
              ? [
                  h.button(
                    [h.OnClick(Message.ClickedCreateNotebook())],
                    ["Create this notebook"],
                  ),
                ]
              : []),
            ...(model.permissions.canEdit
              ? [
                  h.form(
                    [h.OnSubmit(Message.SubmittedNote())],
                    [
                      h.input([
                        h.Value(model.draft),
                        h.Placeholder("Write a note"),
                        h.OnInput((text) => Message.ChangedDraft({ text })),
                      ]),
                      h.button([h.Type("submit")], ["Save"]),
                    ],
                  ),
                ]
              : [h.p([], ["Read-only access (Warded `editor` permission required to write)."])]),
            h.ul(
              [],
              model.notes.map((note) => h.li([], [`${note.author}: ${note.text}`])),
            ),
            ...(model.permissions.canShare
              ? [
                  h.form(
                    [h.OnSubmit(Message.SubmittedShare())],
                    [
                      h.input([
                        h.Value(model.shareSubjectId),
                        h.Placeholder("User ID to share with"),
                        h.OnInput((subjectId) => Message.ChangedShareSubjectId({ subjectId })),
                      ]),
                      h.button(
                        [
                          h.Type("button"),
                          h.OnClick(
                            Message.ChangedShareRelation({
                              relation: model.shareRelation === "viewer" ? "editor" : "viewer",
                            }),
                          ),
                        ],
                        [`Role: ${model.shareRelation}`],
                      ),
                      h.button([h.Type("submit")], ["Share"]),
                    ],
                  ),
                ]
              : []),
            h.button([h.OnClick(Message.ClickedSignOut())], ["Sign out"]),
            h.p([], [model.error ?? ""]),
          ],
        ),
});
