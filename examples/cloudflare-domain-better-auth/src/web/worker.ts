interface Fetcher {
  fetch(request: Request): Promise<Response>;
}

/**
 * The app's Worker: serves the Foldkit static build and forwards `/api/*`
 * (Better Auth, Warded session routes, and NotesApi) to NotesWorker on one
 * first-party origin so the session cookie travels with every RPC and watch.
 */
export default {
  fetch(request: Request, env: { readonly ASSETS: Fetcher; readonly NOTES: Fetcher }) {
    const { pathname } = new URL(request.url);
    return pathname.startsWith("/api") ? env.NOTES.fetch(request) : env.ASSETS.fetch(request);
  },
};
