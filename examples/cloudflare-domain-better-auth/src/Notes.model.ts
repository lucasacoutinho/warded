import * as Domain from "@alchemy.run/domain";
import { Notebook } from "./Notebook.aggregate.ts";
import { Notes } from "./Notes.view.ts";
import { WorkspaceRole } from "./Role.aggregate.ts";

export class NotesModel extends Domain.Model("Notes", {
  aggregates: [Notebook, WorkspaceRole],
  views: [Notes],
}) {}
