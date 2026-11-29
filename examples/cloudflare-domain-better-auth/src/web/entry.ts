import * as Domain from "@alchemy.run/domain";
import * as Effect from "effect/Effect";
import * as FetchHttpClient from "effect/http/FetchHttpClient";
import * as Layer from "effect/Layer";
import * as Socket from "effect/socket/Socket";
import { Runtime } from "foldkit";
import { NotebookId } from "../Notebook.id.ts";
import { NotesApi } from "../NotesApi.api.ts";
import { UserId } from "../User.id.ts";
import { auth } from "./auth.ts";
import { Flags, init, Model, subscriptions, update, view } from "./Notes.ts";

const selectedNotebookId = (): NotebookId => {
  const fromQuery = new URLSearchParams(location.search).get("notebook");
  return NotebookId.make(fromQuery && fromQuery.trim().length > 0 ? fromQuery.trim() : "team-notes");
};

const flags = Effect.promise(() => auth.getSession()).pipe(
  Effect.map(({ data }) => ({
    user: data ? { userId: UserId.make(data.user.id), name: data.user.name } : null,
    notebookId: selectedNotebookId(),
  })),
);

const NotesConnection = NotesApi.layerClient.pipe(
  Layer.provide(Domain.protocolWebSocket(`${location.origin}/api`)),
  Layer.provide(Layer.mergeAll(FetchHttpClient.layer, Socket.layerWebSocketConstructorGlobal)),
);

Runtime.run(
  Runtime.makeApplication({
    Model,
    Flags,
    init,
    update,
    view,
    subscriptions,
    resources: NotesConnection,
    container: document.getElementById("root"),
  }),
  { flags },
);
