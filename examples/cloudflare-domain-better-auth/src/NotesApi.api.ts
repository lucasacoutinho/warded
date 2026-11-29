import * as Domain from "@alchemy.run/domain";
import { NotesModel } from "./Notes.model.ts";

/** What the browser reaches under `/api`. */
export class NotesApi extends Domain.Api("NotesApi", {
  model: NotesModel,
  commands: ["CreateNotebook", "WriteNote", "ShareNotebook", "AssignRoleMember"],
  views: ["Notes"],
}) {}
