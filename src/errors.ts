import { formatObjectRef, formatUserRef, type Tuple } from "./types.ts";

export type OpenFgaValidationCode = 2000 | 2021 | 2022 | 2027;

/**
 * Base class for all typed Warded errors.
 * Every subclass carries a stable `_tag` discriminant so it works natively in both
 * plain TypeScript `instanceof` / `switch (err._tag)` checks and Effect `Effect.catchTag`.
 */
export abstract class WardedBaseError extends Error {
  abstract readonly _tag: string;
  constructor(message: string, options?: { readonly cause?: unknown }) {
    super(message, options?.cause !== undefined ? { cause: options.cause } : undefined);
    this.name = new.target.name;
  }
}

export class WardedValidationError extends WardedBaseError {
  readonly _tag = "WardedValidationError" as const;
  readonly code: OpenFgaValidationCode;
  constructor(params: { readonly code: OpenFgaValidationCode; readonly message: string }) {
    super(params.message);
    this.code = params.code;
  }
}

export class ResolutionTooComplexError extends WardedBaseError {
  readonly _tag = "ResolutionTooComplexError" as const;
  readonly code = 2002 as const;
  readonly maxDepth: number;
  constructor(params: { readonly code?: 2002; readonly maxDepth: number; readonly message: string }) {
    super(params.message);
    this.maxDepth = params.maxDepth;
  }
}

export class ModelParseError extends WardedBaseError {
  readonly _tag = "ModelParseError" as const;
  readonly line?: number;
  constructor(params: { readonly message: string; readonly line?: number }) {
    super(params.message);
    if (params.line !== undefined) this.line = params.line;
  }
}

export class ModelValidationError extends WardedBaseError {
  readonly _tag = "ModelValidationError" as const;
  readonly issues: readonly string[];
  constructor(params: { readonly message: string; readonly issues: readonly string[] }) {
    super(params.message);
    this.issues = params.issues;
  }
}

export class StoreError extends WardedBaseError {
  readonly _tag = "StoreError" as const;
  constructor(params: { readonly message: string; readonly cause?: unknown }) {
    super(params.message, params.cause !== undefined ? { cause: params.cause } : undefined);
  }
}

export class TupleConflictError extends WardedBaseError {
  readonly _tag = "TupleConflictError" as const;
  /** `condition`: the tuple is stored, or written in the same batch, with another condition. */
  readonly kind: "duplicate" | "missing" | "condition";
  constructor(params: {
    readonly kind: "duplicate" | "missing" | "condition";
    readonly message: string;
  }) {
    super(params.message);
    this.kind = params.kind;
  }
}

/** The error for a tuple that is present with another condition. */
export const conditionConflict = (t: Pick<Tuple, "user" | "relation" | "object">): TupleConflictError =>
  new TupleConflictError({
    kind: "condition",
    message: `Cannot write tuple (${formatUserRef(t.user)}, ${t.relation}, ${formatObjectRef(t.object)}): it already has a different condition`,
  });

export class UnauthorizedError extends WardedBaseError {
  readonly _tag = "UnauthorizedError" as const;
  readonly user: string;
  readonly relation: string;
  readonly object: string;
  constructor(params: {
    readonly user: string;
    readonly relation: string;
    readonly object: string;
    readonly message: string;
  }) {
    super(params.message);
    this.user = params.user;
    this.relation = params.relation;
    this.object = params.object;
  }
}

export class McpInsufficientScopeError extends WardedBaseError {
  readonly _tag = "McpInsufficientScopeError" as const;
  readonly requiredScopes: readonly string[];
  readonly missingScopes: readonly string[];
  readonly grantedScopes: readonly string[];
  constructor(params: {
    readonly requiredScopes: readonly string[];
    readonly missingScopes: readonly string[];
    readonly grantedScopes: readonly string[];
    readonly message?: string;
  }) {
    super(
      params.message ??
        `Insufficient OAuth scope: missing ${params.missingScopes.join(" ")}`,
    );
    this.requiredScopes = [...params.requiredScopes];
    this.missingScopes = [...params.missingScopes];
    this.grantedScopes = [...params.grantedScopes];
  }
}

export class AbortedError extends WardedBaseError {
  readonly _tag = "AbortedError" as const;
  constructor(
    input: string | { readonly message?: string; readonly cause?: unknown } = "Warded operation aborted",
    cause?: unknown,
  ) {
    if (typeof input === "string") {
      super(input, cause !== undefined ? { cause } : undefined);
    } else {
      super(
        input.message ?? "Warded operation aborted",
        input.cause !== undefined ? { cause: input.cause } : undefined,
      );
    }
  }
}

export type WardedError =
  | WardedValidationError
  | ResolutionTooComplexError
  | ModelParseError
  | ModelValidationError
  | StoreError
  | TupleConflictError
  | UnauthorizedError
  | McpInsufficientScopeError
  | AbortedError;
