import { expect, test } from "@effect/vitest";
import * as Story from "foldkit/story";
import { NotebookId } from "../src/Notebook.id.ts";
import { UserId } from "../src/User.id.ts";
import {
  CheckPermissions,
  Message,
  type Model,
  ShareNotebook,
  SignIn,
  update,
  WriteNote,
} from "../src/web/Notes.ts";

const nbId = NotebookId.make("team-notes");

const signedOut: Model = {
  user: null,
  notebookId: nbId,
  title: "",
  draft: "",
  shareSubjectId: "",
  shareRelation: "viewer",
  notes: [],
  permissions: { canEdit: false, canShare: false },
  error: null,
};

const sam: Model = {
  ...signedOut,
  user: { userId: UserId.make("u-sam"), name: "Sam" },
  title: "Team Notes",
  permissions: { canEdit: true, canShare: true },
};

const readOnlyAlex: Model = {
  ...signedOut,
  user: { userId: UserId.make("u-alex"), name: "Alex" },
  title: "Team Notes",
  permissions: { canEdit: false, canShare: false },
};

test("signing in sends the browser to the chosen provider", () =>
  Story.story(
    update,
    Story.given(signedOut),
    Story.message(Message.ClickedSignIn({ provider: "github" })),
    Story.Command.resolve(SignIn, Message.Failed({ reason: "Redirecting" })),
    Story.model((next) => expect(next.user).toBeNull()),
  ));

test("an editor writes a note, shares the notebook, and receives live watch updates", () =>
  Story.story(
    update,
    Story.given(sam),
    Story.message(Message.ChangedDraft({ text: "ship warded" })),
    Story.message(Message.SubmittedNote()),
    Story.Command.resolve(WriteNote, Message.Saved()),
    Story.message(Message.ChangedShareSubjectId({ subjectId: "u-alex" })),
    Story.message(Message.ChangedShareRelation({ relation: "editor" })),
    Story.message(Message.SubmittedShare()),
    Story.Command.resolve(ShareNotebook, Message.Saved()),
    Story.message(
      Message.GotNotes({
        title: "Team Notes",
        notes: [{ text: "ship warded", author: "Sam" }],
      }),
    ),
    Story.model((next) => {
      expect(next.draft).toBe("");
      expect(next.shareSubjectId).toBe("");
      expect(next.notes).toEqual([{ text: "ship warded", author: "Sam" }]);
    }),
  ));

test("a read-only viewer cannot submit notes or shares from the UI", () =>
  Story.story(
    update,
    Story.given(readOnlyAlex),
    Story.message(Message.ChangedDraft({ text: "blocked edit" })),
    Story.message(Message.SubmittedNote()),
    Story.message(Message.ChangedShareSubjectId({ subjectId: "u-eve" })),
    Story.message(Message.SubmittedShare()),
    Story.model((next) => {
      // Drafts stay unsubmitted because no WriteNote / ShareNotebook command fired
      expect(next.draft).toBe("blocked edit");
      expect(next.shareSubjectId).toBe("u-eve");
      expect(next.permissions).toEqual({ canEdit: false, canShare: false });
    }),
  ));

test("permission updates from Warded enable edit and share controls", () =>
  Story.story(
    update,
    Story.given(readOnlyAlex),
    Story.message(Message.GotPermissions({ canEdit: true, canShare: false })),
    Story.model((next) => {
      expect(next.permissions).toEqual({ canEdit: true, canShare: false });
      expect(CheckPermissions).toBeDefined();
    }),
  ));
