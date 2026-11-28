import * as Data from "effect/Data";

export type OpenFgaValidationCode = 2000 | 2021 | 2022 | 2027;

export class WardedValidationError extends Data.TaggedError("WardedValidationError")<{
  readonly code: OpenFgaValidationCode;
  readonly message: string;
}> {}

export class ResolutionTooComplexError extends Data.TaggedError("ResolutionTooComplexError")<{
  readonly code: 2002;
  readonly maxDepth: number;
  readonly message: string;
}> {}

export class ModelParseError extends Data.TaggedError("ModelParseError")<{
  readonly message: string;
  readonly line?: number;
}> {}

export class ModelValidationError extends Data.TaggedError("ModelValidationError")<{
  readonly message: string;
  readonly issues: readonly string[];
}> {}

export class StoreError extends Data.TaggedError("StoreError")<{
  readonly message: string;
  readonly cause?: unknown;
}> {}

export class TupleConflictError extends Data.TaggedError("TupleConflictError")<{
  readonly kind: "duplicate" | "missing";
  readonly message: string;
}> {}

export class UnauthorizedError extends Data.TaggedError("UnauthorizedError")<{
  readonly user: string;
  readonly relation: string;
  readonly object: string;
  readonly message: string;
}> {}

export type WardedError =
  | WardedValidationError
  | ResolutionTooComplexError
  | ModelParseError
  | ModelValidationError
  | StoreError
  | TupleConflictError;
