import * as Context from "effect/Context";
import * as Layer from "effect/Layer";
import {
  Warded,
  WardedMemoryLive,
  type EffectWardedClient,
} from "@lucasacoutinho/warded/effect";
import { NotesAuthzSchema } from "./Authz.schema.ts";

/**
 * Schema-typed Warded client bound to {@link NotesAuthzSchema}.
 *
 * Swap `WardedMemoryLive` for `WardedPgLive` from `@lucasacoutinho/warded/pg/effect` when
 * backing the Worker with Postgres (for example over Cloudflare Hyperdrive).
 */
export class NotesAuthz extends Context.Service<
  NotesAuthz,
  EffectWardedClient<typeof NotesAuthzSchema>
>()("Notes/Authz") {}

export const NotesAuthzLive = Layer.effect(
  NotesAuthz,
  Warded.forSchema(NotesAuthzSchema),
);

export const NotesAuthzMemoryLive = NotesAuthzLive.pipe(
  Layer.provideMerge(WardedMemoryLive),
);
