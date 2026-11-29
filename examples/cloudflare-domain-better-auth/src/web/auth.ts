import { createAuthClient } from "better-auth/client";
import { organizationClient } from "better-auth/client/plugins";
import { wardedClient } from "@lucasacoutinho/warded/better-auth/client";
import { NotesAuthzSchema } from "../Authz.schema.ts";

/**
 * Better Auth browser client on the app's own origin, extended with Better Auth's
 * organization client and Warded's typed `auth.authz` permission client.
 */
export const auth = createAuthClient({
  plugins: [organizationClient(), wardedClient(NotesAuthzSchema)],
});
