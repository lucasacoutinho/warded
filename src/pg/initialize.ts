import type { PgMakeBaseOptions, PgWardedStore } from "./store.ts";

export async function initialize(
  store: PgWardedStore,
  options: PgMakeBaseOptions,
): Promise<PgWardedStore> {
  try {
    if (options.migrate) await store.migrate(options.migrationsFolder);
    if (options.enableRls) await store.enableRls();
    return store;
  } catch (err) {
    try {
      await store.dispose?.();
    } catch {
      // Preserve the migration or RLS error.
    }
    throw err;
  }
}
