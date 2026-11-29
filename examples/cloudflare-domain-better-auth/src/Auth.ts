import { BetterAuth, type BetterAuthApiError } from "@alchemy.run/better-auth";
import type { RuntimeContext } from "alchemy";
import type { HttpEffect } from "alchemy/Http";
import { organization } from "better-auth/plugins/organization";
import * as Config from "effect/Config";
import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Redacted from "effect/Redacted";
import {
  createOrganizationSyncHooks,
  wardedBetterAuthPlugin,
} from "@lucasacoutinho/warded/better-auth";
import { createEffectWardedAdapter } from "@lucasacoutinho/warded/better-auth/effect";
import { Warded } from "@lucasacoutinho/warded/effect";
import { NotesAuthzSchema } from "./Authz.schema.ts";

export interface AuthSession {
  readonly user: {
    readonly id: string;
    readonly name: string;
  };
  readonly session: {
    readonly activeOrganizationId?: string | null | undefined;
  };
}

/** What the Worker needs from better-auth: its routes, and the session behind a request. */
export class Auth extends Context.Service<
  Auth,
  {
    readonly fetch: HttpEffect<RuntimeContext>;
    readonly getSession: (
      headers: Headers,
    ) => Effect.Effect<AuthSession | null, BetterAuthApiError, RuntimeContext>;
  }
>()("Notes/Auth") {}

/**
 * Better Auth configured with GitHub and Google sign-in, organization and team
 * sync hooks into Warded, and Warded's fail-closed browser permission routes
 * (`/api/auth/warded/*`).
 */
export const AuthLive = Layer.effect(
  Auth,
  Effect.gen(function* () {
    const warded = yield* Warded;
    const adapter = createEffectWardedAdapter(warded, {
      defaultModel: NotesAuthzSchema,
    });
    const baseURL = yield* Config.String("AUTH_BASE_URL").pipe(Config.option);
    return yield* BetterAuth({
      basePath: "/api/auth",
      baseURL: Option.getOrUndefined(baseURL),
      socialProviders: {
        github: {
          clientId: yield* Config.String("GITHUB_CLIENT_ID"),
          clientSecret: Redacted.value(yield* Config.Redacted("GITHUB_CLIENT_SECRET")),
        },
        google: {
          clientId: yield* Config.String("GOOGLE_CLIENT_ID"),
          clientSecret: Redacted.value(yield* Config.Redacted("GOOGLE_CLIENT_SECRET")),
        },
      },
      plugins: [
        organization({
          teams: { enabled: true },
          organizationHooks: createOrganizationSyncHooks(adapter),
        }),
        wardedBetterAuthPlugin(adapter),
      ],
    });
  }),
);
