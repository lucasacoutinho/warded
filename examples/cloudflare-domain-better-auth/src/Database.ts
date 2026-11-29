import * as Cloudflare from "@alchemy.run/cloudflare";

/** better-auth's users, organizations, teams, accounts, and sessions. */
export const AuthDb = Cloudflare.D1.Database("AuthDb");
