// Warded: formally verified OpenFGA 1.1 / Zanzibar ReBAC & CEL ABAC engine.
// Zero-dependency Promise-first root entrypoint (zero `effect` imports).
// For native Effect v4 services, layers, and streams, import from "@lucasacoutinho/warded/effect".

export * as Warded from "./runtime.ts";
export * as Schema from "./schema.ts";
export * as Cel from "./cel-builder.ts";
export * as Store from "./store.ts";
export * as Dsl from "./dsl.ts";
export * as Eval from "./eval.ts";
export * as Tuple from "./types.ts";

export { CheckCache, type CheckCacheEntry, type CheckCacheEntry as CacheEntry } from "./cache.ts";

export {
  AbortedError,
  McpInsufficientScopeError,
  ModelParseError,
  ModelValidationError,
  ResolutionTooComplexError,
  StoreError,
  TupleConflictError,
  UnauthorizedError,
  WardedBaseError,
  WardedValidationError,
  type WardedError,
} from "./errors.ts";

export type {
  AssertionInput,
  AssertionResult,
  AuthModel,
  CheckNode,
  CheckOutcome,
  CondEval,
  ConditionDef,
  ConditionParamType,
  CondOutcome,
  ConsistencyPreference,
  DirectRestriction,
  DirectUserRef,
  ExpandTree,
  ModelRecord,
  ObjectRef,
  RelationDef,
  StoreRecord,
  Tuple as TupleRecord,
  TupleChange,
  TupleCondition,
  TupleInput,
  TypeDef,
  UserFilter,
  UserRef,
  UsersetExpr,
  UsersetUserRef,
  WildcardUserRef,
} from "./types.ts";

export type {
  BatchCanEntry,
  BatchCanOptions,
  BatchCheckItem,
  BatchCheckOptions,
  BatchCheckRequest,
  BatchCheckResponse,
  BatchCheckSingleResult,
  CheckRequest,
  CheckResponse,
  ExpandRequest,
  ListObjectsRequest,
  ListUsersRequest,
  ReadAssertionsRequest,
  ReadChangesRequest,
  ReadRequest,
  RunAssertionsRequest,
  TenantClient,
  TypedBatchCheckItem,
  TypedCheckOptions,
  TypedExpandOptions,
  TypedListOptions,
  WardedClient,
  WardedEngine,
  WriteAssertionsRequest,
  WriteRequest,
} from "./runtime.ts";

export type {
  ConditionBinding,
  ConditionBuilder,
  ConditionHandle,
  ConditionParamMap,
  ConditionTemplate,
  ContextFor,
  DirectRestrictionSpec,
  EntityHandle,
  EntityInstance,
  EntityRelationHandle,
  EntityWildcardHandle,
  NormalizeModelInput,
  ObjectRelationInstance,
  ObjectRelationTarget,
  ReachableConditions,
  RelationBuilder,
  SchemaAnyContext,
  SchemaConditions,
  SchemaDiff,
  SchemaEntities,
  SchemaRelationName,
  SchemaRevokeTuple,
  SchemaTypeName,
  SchemaTypesWithRelations,
  SchemaUserFilterInput,
  SchemaUserInput,
  SchemaWriteTuple,
  TtuRefSpec,
  TypedGrantTuple,
  TypedObjectInput,
  TypedRevokeTuple,
  UserRefForFilter,
  WardedSchema,
} from "./schema.ts";

export type {
  CelParamProxy,
  InferParamRecord,
  InferParamTsType,
  ParamTypeSpec,
} from "./cel-builder.ts";

export type {
  AssertionsStoreBackend,
  BackendFastPath,
  ListStoresOptions,
  ModelStoreBackend,
  PaginationOptions,
  ReadChangesOptions,
  StoreRegistryBackend,
  TenantSnapshot,
  TupleFilter,
  TupleMutationBatch,
  TupleMutationResult,
  TupleRead,
  TupleReadResult,
  TupleSetReader,
  TupleStoreBackend,
  WardedStore,
} from "./store.ts";

export type {
  OpenFgaAuthorizationModelJson,
  OpenFgaConditionParamTypeJson,
  OpenFgaRelationReferenceJson,
  OpenFgaUsersetJson,
} from "./dsl.ts";
