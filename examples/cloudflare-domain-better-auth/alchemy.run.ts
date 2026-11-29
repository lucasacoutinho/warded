import * as Cloudflare from "@alchemy.run/cloudflare";
import * as DomainCloudflare from "@alchemy.run/domain/Cloudflare";
import * as Alchemy from "alchemy";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import NotesWorker from "./src/NotesWorker.ts";

export default Alchemy.Stack(
  "WardedDomainBetterAuth",
  {
    providers: Layer.mergeAll(Cloudflare.providers(), DomainCloudflare.providers()),
    state: Cloudflare.state(),
  },
  Effect.gen(function* () {
    const notes = yield* NotesWorker;
    // The Foldkit app, built with Vite. Its Worker serves static assets and
    // forwards /api/* to NotesWorker so Better Auth, Warded, and NotesApi
    // share one first-party origin.
    const app = yield* Cloudflare.Website.Foldkit("NotesApp", {
      main: "src/web/worker.ts",
      env: { NOTES: notes },
      assets: { runWorkerFirst: ["/api", "/api/*"] },
    });
    return { url: app.url.as<string>() };
  }),
);
