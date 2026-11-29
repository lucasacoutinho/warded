import * as Domain from "@alchemy.run/domain";

/** Warded denied the requested action on this notebook or role. */
export class Forbidden extends Domain.Rejection(
  "Forbidden",
  {},
  { httpApiStatus: 403, description: "Warded denied this action." },
) {}

/** A notebook with this id already exists. */
export class NotebookAlreadyExists extends Domain.Rejection(
  "NotebookAlreadyExists",
  {},
  { httpApiStatus: 409 },
) {}
