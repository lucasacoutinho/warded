// Shared pure planning & aggregation helpers for Warded-backed Better Auth `hasPermission`.
// Zero Node.js, Effect, or better-auth runtime imports.

import { WardedValidationError } from "../errors.ts";
import type { BatchCheckItem } from "../runtime.ts";
import {
  formatObjectRef,
  normalizeObjectRef,
  type AuthModel,
  type ObjectRef,
  type TupleInput,
} from "../types.ts";
import { resolveMappingConfig, type RoleMappingOptions } from "./mapping.ts";
import {
  evaluatePermissionEntries,
  modelHasRelation,
  normalizePermissionRequest,
  resolveResourcePermissionRelation,
  type BetterAuthPermissionCheckEntry,
  type BetterAuthPermissionConnector,
  type BetterAuthPermissionRequest,
  type BetterAuthStatements,
} from "./rbac.ts";

export interface HasPermissionResponse {
  readonly allowed: boolean;
  readonly success: boolean;
  readonly results: Readonly<Record<string, boolean>>;
  readonly consistencyToken: number;
}

export interface SessionHasPermissionParams {
  readonly permissions: BetterAuthPermissionRequest<any>;
  readonly connector?: BetterAuthPermissionConnector;
  readonly organizationId?: string;
  readonly tenantId?: string;
  readonly resource?: string | ObjectRef;
  readonly resourceId?: string;
  readonly context?: Readonly<Record<string, unknown>>;
  readonly contextualTuples?: readonly TupleInput[];
}

export interface PermissionPlanConfig extends RoleMappingOptions {
  readonly statements?: BetterAuthStatements;
  readonly model?: AuthModel;
  readonly resolveResourceRelation?: (
    resource: string,
    action: string,
    objectType: string,
  ) => string | undefined;
}

export interface PreparedPermissionBatch {
  readonly entries: readonly BetterAuthPermissionCheckEntry[];
  readonly connector: BetterAuthPermissionConnector;
  readonly checks: readonly BatchCheckItem[];
  readonly presetResults: Record<string, boolean>;
}

const isKnownStatement = (
  statements: BetterAuthStatements | undefined,
  resource: string,
  action: string,
): boolean => {
  if (!statements) return true;
  if (!Object.hasOwn(statements, resource)) return false;
  const actions = statements[resource];
  return Array.isArray(actions) && actions.includes(action);
};

/**
 * Expand a Better Auth permission request into a deduplicated list of Warded `BatchCheckItem`s
 * (plus any immediately-denied unknown permissions), supporting both org-level and object-level checks.
 */
export function preparePermissionBatch(args: {
  readonly config: PermissionPlanConfig;
  readonly user: string;
  readonly organizationId?: string;
  readonly params: {
    readonly permissions: Readonly<Record<string, unknown>>;
    readonly connector?: BetterAuthPermissionConnector;
    readonly resource?: string | ObjectRef;
    readonly resourceId?: string;
    readonly context?: Readonly<Record<string, unknown>>;
    readonly contextualTuples?: readonly TupleInput[];
  };
  readonly maxChecks?: number;
}): PreparedPermissionBatch {
  const { config, user, organizationId, params, maxChecks } = args;
  const cfg = resolveMappingConfig(config);
  const connector: BetterAuthPermissionConnector = params.connector === "OR" ? "OR" : "AND";

  if (params.resource !== undefined && params.resourceId !== undefined) {
    throw new WardedValidationError({
      code: 2000,
      message: "Cannot specify both 'resource' and 'resourceId' in hasPermission",
    });
  }

  const entries = normalizePermissionRequest(params.permissions);
  if (!entries) {
    throw new WardedValidationError({
      code: 2000,
      message: "Invalid 'permissions' map: expected resource keys mapped to action arrays",
    });
  }

  let targetObject: ObjectRef | undefined;
  if (params.resource !== undefined) {
    const ref = normalizeObjectRef(params.resource);
    if (!ref) {
      throw new WardedValidationError({
        code: 2000,
        message: `Invalid 'resource' object reference: ${String(params.resource)}`,
      });
    }
    targetObject = ref;
  } else if (params.resourceId !== undefined) {
    if (entries.length > 1) {
      throw new WardedValidationError({
        code: 2000,
        message:
          "Cannot use 'resourceId' with multiple resources in 'permissions'; pass 'resource' or check one resource at a time",
      });
    }
    if (entries.length === 1) {
      const ref = normalizeObjectRef({ typeName: entries[0]!.resource, id: params.resourceId });
      if (!ref) {
        throw new WardedValidationError({
          code: 2000,
          message: `Invalid 'resourceId' '${params.resourceId}' for resource '${entries[0]!.resource}'`,
        });
      }
      targetObject = ref;
    }
  } else if (entries.length > 0) {
    if (!organizationId) {
      throw new WardedValidationError({
        code: 2000,
        message: "Missing organizationId for organization-level hasPermission check",
      });
    }
    const orgRef = normalizeObjectRef({ typeName: cfg.organizationType, id: organizationId });
    if (!orgRef) {
      throw new WardedValidationError({
        code: 2000,
        message: `Invalid organizationId '${organizationId}'`,
      });
    }
    targetObject = orgRef;
  }

  const presetResults = Object.create(null) as Record<string, boolean>;
  const checks: BatchCheckItem[] = [];
  const seenKeys = new Set<string>();
  const isResourceScoped = params.resource !== undefined || params.resourceId !== undefined;

  for (const entry of entries) {
    if (
      isResourceScoped &&
      targetObject &&
      params.resource !== undefined &&
      !config.resolveResourceRelation &&
      targetObject.typeName !== entry.resource
    ) {
      throw new WardedValidationError({
        code: 2000,
        message: `Resource object type '${targetObject.typeName}' does not match permission resource '${entry.resource}'`,
      });
    }
    for (const action of entry.actions) {
      const key = `${entry.resource}:${action}`;
      if (seenKeys.has(key)) continue;
      seenKeys.add(key);

      if (maxChecks !== undefined && seenKeys.size > maxChecks) {
        throw new WardedValidationError({
          code: 2000,
          message: `Permission check count (${seenKeys.size}) exceeds maximum allowed (${maxChecks})`,
        });
      }

      if (!isKnownStatement(config.statements, entry.resource, action)) {
        presetResults[key] = false;
        continue;
      }

      if (!targetObject) {
        presetResults[key] = false;
        continue;
      }

      if (isResourceScoped) {
        const relation = resolveResourcePermissionRelation(
          config.model,
          targetObject.typeName,
          entry.resource,
          action,
          config.resolveResourceRelation,
        );
        if (!relation || !modelHasRelation(config.model, targetObject.typeName, relation)) {
          presetResults[key] = false;
          continue;
        }
        checks.push({
          correlationId: key,
          user,
          relation,
          object: formatObjectRef(targetObject),
          ...(params.context !== undefined ? { context: params.context } : {}),
          ...(params.contextualTuples !== undefined
            ? { contextualTuples: params.contextualTuples }
            : {}),
        });
      } else {
        const relation = cfg.permissionRelationName(entry.resource, action);
        if (!modelHasRelation(config.model, cfg.organizationType, relation)) {
          presetResults[key] = false;
          continue;
        }
        checks.push({
          correlationId: key,
          user,
          relation,
          object: formatObjectRef(targetObject),
          ...(params.context !== undefined ? { context: params.context } : {}),
          ...(params.contextualTuples !== undefined
            ? { contextualTuples: params.contextualTuples }
            : {}),
        });
      }
    }
  }

  return { entries, connector, checks, presetResults };
}

export function finalizePermissionResponse(
  plan: PreparedPermissionBatch,
  batchResults: Readonly<Record<string, boolean>>,
  consistencyToken: number,
): HasPermissionResponse {
  const results = Object.create(null) as Record<string, boolean>;
  for (const [k, v] of Object.entries(plan.presetResults)) {
    results[k] = v;
  }
  for (const [k, v] of Object.entries(batchResults)) {
    results[k] = v;
  }
  const allowed = evaluatePermissionEntries(plan.entries, results, plan.connector);
  return {
    allowed,
    success: allowed,
    results,
    consistencyToken,
  };
}

export function formatDeniedPermissionsMessage(
  plan: PreparedPermissionBatch,
  results: Readonly<Record<string, boolean>>,
): string {
  const denied: string[] = [];
  for (const entry of plan.entries) {
    if (entry.actions.length === 0) {
      denied.push(`${entry.resource}:<none>`);
      continue;
    }
    for (const action of entry.actions) {
      const key = `${entry.resource}:${action}`;
      if (results[key] !== true && !denied.includes(key)) {
        denied.push(key);
      }
    }
  }
  return denied.length > 0
    ? `Forbidden: lacks permission(s) ${denied.join(", ")}`
    : "Forbidden: permission denied";
}
