import * as Effect from "effect/Effect";
import { composeModularDsl, parseDsl, validateModel } from "../dsl.ts";
import { ModelParseError, ModelValidationError } from "../errors.ts";
import type { AuthModel } from "../types.ts";

export const parseDslEffect = (source: string): Effect.Effect<AuthModel, ModelParseError> =>
  Effect.try({
    try: () => parseDsl(source),
    catch: (err) =>
      err instanceof ModelParseError ? err : new ModelParseError({ message: String(err) }),
  });

export const validateModelEffect = (
  model: AuthModel,
): Effect.Effect<AuthModel, ModelValidationError> => {
  const issues = validateModel(model);
  return issues.length === 0
    ? Effect.succeed(model)
    : Effect.fail(
        new ModelValidationError({
          message: `Invalid authorization model: ${issues[0]}`,
          issues,
        }),
      );
};

export const composeModularDslEffect = (
  sources: readonly string[],
): Effect.Effect<AuthModel, ModelParseError | ModelValidationError> =>
  Effect.try({
    try: () => composeModularDsl(sources),
    catch: (err) =>
      err instanceof ModelParseError ? err : new ModelParseError({ message: String(err) }),
  }).pipe(Effect.flatMap(validateModelEffect));
