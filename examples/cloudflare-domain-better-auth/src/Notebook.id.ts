import * as Schema from "effect/Schema";

/** A shared notebook's id. */
export const NotebookId = Schema.String.pipe(Schema.brand("NotebookId"));
export type NotebookId = typeof NotebookId.Type;
