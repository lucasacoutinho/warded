import { drizzle, type PostgresPgliteConnection } from "drizzle-orm/postgres/pglite";
import { initialize } from "./initialize.ts";
import { fromDb, type PgMakeBaseOptions, type PgWardedStore } from "./store.ts";

export type PgMakeOptions = PgMakeBaseOptions & { readonly pglite: PostgresPgliteConnection };

/** Warded owns the Drizzle pool. A PGlite instance supplied by the caller stays theirs. */
export async function make({ pglite, ...options }: PgMakeOptions): Promise<PgWardedStore> {
  const db = drizzle({ connection: pglite });
  return initialize(fromDb(db, { ...options, dispose: () => db.$client.end() }), options);
}

export const PgStore = { make } as const;
