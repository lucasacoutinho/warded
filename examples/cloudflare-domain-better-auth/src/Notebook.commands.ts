import * as Domain from "@alchemy.run/domain";
import * as Schema from "effect/Schema";
import { NotebookAuthz } from "./Authz.middleware.ts";
import { Forbidden, NotebookAlreadyExists } from "./Forbidden.rejection.ts";
import { NotebookId } from "./Notebook.id.ts";
import { RoleId } from "./Role.id.ts";
import { Session } from "./Session.middleware.ts";
import { UserId } from "./User.id.ts";

export class NotebookCreated extends Domain.Event("NotebookCreated", {
  title: Schema.String,
  ownerId: UserId,
  tenantId: Schema.String,
}) {}

export class NoteWritten extends Domain.Event("NoteWritten", {
  text: Schema.String,
  author: Schema.String,
}) {}

export const ShareSubjectKind = Schema.Literals(["user", "role"]);
export const ShareRelation = Schema.Literals(["viewer", "editor", "blocked"]);
export const ShareAction = Schema.Literals(["grant", "revoke"]);

export class NotebookShared extends Domain.Event("NotebookShared", {
  subjectKind: ShareSubjectKind,
  subjectId: Schema.String,
  relation: ShareRelation,
  action: ShareAction,
  actorId: UserId,
}) {}

export class RoleMemberChanged extends Domain.Event("RoleMemberChanged", {
  userId: UserId,
  action: ShareAction,
  actorId: UserId,
}) {}

/** Create a notebook and register the caller as its Warded owner. */
export class CreateNotebook extends Domain.Command("CreateNotebook", {
  target: NotebookId,
  middleware: [NotebookAuthz, Session],
  input: { title: Schema.NonEmptyString },
  events: [NotebookCreated],
  rejects: [NotebookAlreadyExists],
}) {}

/** Append a note to a notebook. Requires Warded `editor` permission. */
export class WriteNote extends Domain.Command("WriteNote", {
  target: NotebookId,
  middleware: [NotebookAuthz, Session],
  input: { text: Schema.NonEmptyString },
  events: [NoteWritten],
  rejects: [Forbidden],
}) {}

/** Grant, revoke, or block access on a notebook. Requires Warded `owner` permission. */
export class ShareNotebook extends Domain.Command("ShareNotebook", {
  target: NotebookId,
  middleware: [NotebookAuthz, Session],
  input: {
    subjectKind: ShareSubjectKind,
    subjectId: Schema.NonEmptyString,
    relation: ShareRelation,
    action: ShareAction,
  },
  events: [NotebookShared],
  rejects: [Forbidden],
}) {}

/** Assign or remove a user from a dynamic custom workspace role. */
export class AssignRoleMember extends Domain.Command("AssignRoleMember", {
  target: RoleId,
  middleware: [NotebookAuthz, Session],
  input: {
    userId: UserId,
    action: ShareAction,
  },
  events: [RoleMemberChanged],
  rejects: [Forbidden],
}) {}
