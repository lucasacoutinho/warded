// Native Effect v4 entrypoint for Warded (`@lucasacoutinho/warded/effect`).
// Uses `Context.Service`, `Layer`, `Effect`, and `Stream` with typed error channels.

export {
  Warded,
  WardedFromStore,
  WardedLive,
  WardedMemoryLive,
  makeWardedService,
  type EffectTenantClient,
  type EffectWardedClient,
  type WardedServiceShape,
} from "./service.ts";

export {
  AssertionsStore,
  MemoryAssertionsStoreLive,
  MemoryModelStoreLive,
  MemoryStoreLive,
  MemoryStoreRegistryLive,
  MemoryTupleStoreLive,
  ModelStore,
  StoreFromBackend,
  StoreRegistry,
  TupleStore,
  WardedBackendFastPath,
  liftWardedStore,
  makeMemoryAssertionsStoreEffect,
  makeMemoryModelStoreEffect,
  makeMemoryStoreRegistryEffect,
  makeMemoryTupleStoreEffect,
  parseStrictOffsetTokenEffect,
  parseStrictPageSizeEffect,
  parseStrictStartTimeEffect,
  type AssertionsStoreShape,
  type ModelStoreShape,
  type StoreRegistryShape,
  type TupleStoreShape,
  type WardedBackendFastPathShape,
} from "./store.ts";

export {
  composeModularDslEffect,
  parseDslEffect,
  validateModelEffect,
} from "./dsl.ts";

export {
  checkStrictEffect,
  evalCheckScopedEffect,
  type EffectScopedTupleLookup,
} from "./eval.ts";

export * as Schema from "../schema.ts";
export * as Cel from "../cel-builder.ts";
export * as Dsl from "../dsl.ts";
export * as Eval from "../eval.ts";

export {
  AbortedError,
  ModelParseError,
  ModelValidationError,
  ResolutionTooComplexError,
  StoreError,
  TupleConflictError,
  UnauthorizedError,
  WardedBaseError,
  WardedValidationError,
  type WardedError,
} from "../errors.ts";
