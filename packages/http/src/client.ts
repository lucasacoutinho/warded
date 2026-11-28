import { HttpApiClient, OpenApi } from "effect/http-api";
import { WardedHttpApi } from "./spec.ts";

/**
 * Construct a fully typed Effect `HttpApiClient` for Warded's OpenFGA-compatible API.
 */
export const makeWardedHttpClient = (options?: { readonly baseUrl?: string | URL }) =>
  HttpApiClient.make(WardedHttpApi, options);

/**
 * Generate the OpenAPI 3.1.0 specification object for Warded's HTTP API.
 */
export const generateWardedOpenApi = () => OpenApi.fromApi(WardedHttpApi);
