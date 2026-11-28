import { DrizzlePostgresClient as DrizzleDefaultClient } from "drizzle-orm/postgres/client/effect";
import { DrizzlePostgresClient as DrizzlePgliteClient } from "drizzle-orm/postgres/client/effect/pglite";
import * as PgDrizzle from "drizzle-orm/postgres/effect";
import * as Cause from "effect/Cause";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Layer from "effect/Layer";
import * as ManagedRuntime from "effect/ManagedRuntime";
import * as Redacted from "effect/Redacted";
import {
  createWardedClient,
  Warded,
  type TypedAuthModel,
  type WardedClient,
} from "warded";
import { enableTenantRls } from "./rls.ts";
import {
  DEFAULT_MIGRATIONS_FOLDER,
  migrateWarded,
  WardedPgLive,
  WardedPgRlsLive,
} from "./store.ts";

export type PGliteInstance = Parameters<typeof DrizzlePgliteClient.layer>[0];

export interface PgWardedBaseOptions {
  /** Run Drizzle SQL migrations automatically during `createPgWarded`. Defaults to `false`. */
  readonly migrate?: boolean;
  /** Custom path to Drizzle SQL migrations folder. */
  readonly migrationsFolder?: string;
  /**
   * Wrap every tenant query in a transaction binding `app.tenant_id` via `set_config`
   * so Postgres Row-Level Security policies apply under non-superuser roles (and table
   * owners once `enableTenantRls` applies `FORCE ROW LEVEL SECURITY`).
   */
  readonly enforceRls?: boolean;
  /** Apply Warded's Postgres Row-Level Security policies on startup (`enableTenantRls`, requires table owner). */
  readonly enableRls?: boolean;
}

export interface PgWardedUrlOptions extends PgWardedBaseOptions {
  /** Standard PostgreSQL connection URL (`postgres://user:pass@host:5432/db`). */
  readonly url: string;
  readonly ssl?: boolean | "require" | "verify-ca" | "verify-full";
  readonly maxConnections?: number;
  readonly applicationName?: string;
}

export interface PgWardedPgliteOptions extends PgWardedBaseOptions {
  /** Existing PGlite instance for local development, tests, or embedded Postgres. */
  readonly pglite: PGliteInstance;
}

export type CreatePgWardedOptions = PgWardedUrlOptions | PgWardedPgliteOptions;

export interface PgWardedClient<M extends TypedAuthModel<any, any>> extends WardedClient<M> {
  /** Apply Warded's Drizzle SQL migrations to the connected Postgres database. */
  readonly migrate: (migrationsFolder?: string) => Promise<void>;
  /** Enable Postgres Row-Level Security policies across all Warded tables. */
  readonly enableRls: () => Promise<void>;
}

const runRuntimeUnwrapped = async <A, E, R>(
  runtime: ManagedRuntime.ManagedRuntime<R, any>,
  effect: Effect.Effect<A, E, R>,
): Promise<A> => {
  const exit = await runtime.runPromiseExit(effect);
  if (Exit.isSuccess(exit)) return exit.value;
  throw Cause.squash(exit.cause);
};

/**
 * Create a plain async/Promise, schema-typed Postgres-backed Warded client.
 * Requires no Effect imports in application code.
 */
export async function createPgWarded<M extends TypedAuthModel<any, any>>(
  model: M,
  options: CreatePgWardedOptions,
): Promise<PgWardedClient<M>> {
  const clientLayer =
    "pglite" in options
      ? DrizzlePgliteClient.layer(options.pglite)
      : DrizzleDefaultClient.layer({
          url: Redacted.make(options.url),
          ...(options.ssl !== undefined ? { ssl: options.ssl } : {}),
          ...(options.maxConnections !== undefined
            ? { maxConnections: options.maxConnections }
            : {}),
          ...(options.applicationName !== undefined
            ? { applicationName: options.applicationName }
            : {}),
        });

  const wardedLayer = (options.enforceRls ? WardedPgRlsLive : WardedPgLive).pipe(
    Layer.provideMerge(clientLayer),
  );
  const runtime = ManagedRuntime.make(wardedLayer);

  const migrate = (folder?: string): Promise<void> =>
    runRuntimeUnwrapped(runtime, migrateWarded(folder ?? options.migrationsFolder ?? DEFAULT_MIGRATIONS_FOLDER));

  const enableRls = (): Promise<void> =>
    runRuntimeUnwrapped(
      runtime,
      Effect.flatMap(PgDrizzle.makeWithDefaults(), (db) => enableTenantRls(db)),
    );

  try {
    if (options.migrate) {
      await migrate();
    }
    if (options.enableRls) {
      await enableRls();
    }
    const service = await runRuntimeUnwrapped(runtime, Warded);
    const base = createWardedClient(service, model, {
      dispose: () => runtime.dispose(),
    });
    return {
      ...base,
      migrate,
      enableRls,
    };
  } catch (err) {
    await runtime.dispose().catch(() => {});
    throw err;
  }
}
