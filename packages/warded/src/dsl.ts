import * as Effect from "effect/Effect";
import { ModelParseError, ModelValidationError } from "./errors.ts";
import type {
  AuthModel,
  ConditionDef,
  ConditionParamType,
  DirectRestriction,
  RelationDef,
  TypeDef,
  UsersetExpr,
} from "./types.ts";

interface Token {
  readonly kind: "lbracket" | "rbracket" | "lparen" | "rparen" | "comma" | "ident";
  readonly value: string;
}

function tokenizeExpr(input: string, lineNumber: number): Token[] {
  const tokens: Token[] = [];
  let i = 0;
  while (i < input.length) {
    const ch = input[i]!;
    if (ch === " " || ch === "\t" || ch === "\r" || ch === "\n") {
      i++;
      continue;
    }
    if (ch === "[") { tokens.push({ kind: "lbracket", value: "[" }); i++; continue; }
    if (ch === "]") { tokens.push({ kind: "rbracket", value: "]" }); i++; continue; }
    if (ch === "(") { tokens.push({ kind: "lparen", value: "(" }); i++; continue; }
    if (ch === ")") { tokens.push({ kind: "rparen", value: ")" }); i++; continue; }
    if (ch === ",") { tokens.push({ kind: "comma", value: "," }); i++; continue; }
    const start = i;
    while (i < input.length && !/[\s[\](),]/.test(input[i]!)) i++;
    if (i === start) {
      throw new ModelParseError({
        message: `Unexpected character '${ch}' in relation expression`,
        line: lineNumber,
      });
    }
    tokens.push({ kind: "ident", value: input.slice(start, i) });
  }
  return tokens;
}

function parseRestrictionItem(
  raw: string,
  conditionName: string | undefined,
  lineNumber: number,
): DirectRestriction {
  const condPart = conditionName !== undefined ? { conditionName } : {};
  const hashIdx = raw.indexOf("#");
  if (hashIdx !== -1) {
    const typeName = raw.slice(0, hashIdx);
    const relation = raw.slice(hashIdx + 1);
    if (!typeName || !relation) {
      throw new ModelParseError({
        message: `Invalid userset type restriction '${raw}'`,
        line: lineNumber,
      });
    }
    return { kind: "userset", typeName, relation, ...condPart };
  }
  const colonIdx = raw.indexOf(":");
  if (colonIdx !== -1) {
    const typeName = raw.slice(0, colonIdx);
    const suffix = raw.slice(colonIdx + 1);
    if (!typeName || suffix !== "*") {
      throw new ModelParseError({
        message: `Invalid wildcard type restriction '${raw}'`,
        line: lineNumber,
      });
    }
    return { kind: "wildcard", typeName, ...condPart };
  }
  if (!raw) {
    throw new ModelParseError({ message: "Empty direct type restriction", line: lineNumber });
  }
  return { kind: "direct", typeName: raw, ...condPart };
}

class ExprParser {
  private pos = 0;
  readonly restrictions: DirectRestriction[] = [];

  constructor(
    private readonly tokens: readonly Token[],
    private readonly lineNumber: number,
  ) {}

  private peek(offset = 0): Token | undefined {
    return this.tokens[this.pos + offset];
  }

  private consume(): Token {
    const tok = this.tokens[this.pos];
    if (!tok) {
      throw new ModelParseError({
        message: "Unexpected end of relation expression",
        line: this.lineNumber,
      });
    }
    this.pos++;
    return tok;
  }

  parse(): UsersetExpr {
    const expr = this.parseBinary();
    if (this.pos < this.tokens.length) {
      throw new ModelParseError({
        message: `Unexpected token '${this.tokens[this.pos]!.value}' in relation expression`,
        line: this.lineNumber,
      });
    }
    return expr;
  }

  private parseBinary(): UsersetExpr {
    let left = this.parseAtom();
    while (this.pos < this.tokens.length) {
      const tok = this.peek();
      if (!tok || tok.kind !== "ident") break;

      if (tok.value === "or") {
        this.consume();
        const right = this.parseAtom();
        left = { kind: "union", lhs: left, rhs: right };
      } else if (tok.value === "and") {
        this.consume();
        const right = this.parseAtom();
        left = { kind: "intersection", lhs: left, rhs: right };
      } else if (
        tok.value === "but" &&
        this.peek(1)?.kind === "ident" &&
        this.peek(1)?.value === "not"
      ) {
        this.consume();
        this.consume();
        const right = this.parseAtom();
        left = { kind: "exclusion", base: left, subtract: right };
      } else {
        break;
      }
    }
    return left;
  }

  private parseAtom(): UsersetExpr {
    const tok = this.peek();
    if (!tok) {
      throw new ModelParseError({ message: "Expected relation term", line: this.lineNumber });
    }

    if (tok.kind === "lparen") {
      this.consume();
      const inner = this.parseBinary();
      const close = this.peek();
      if (!close || close.kind !== "rparen") {
        throw new ModelParseError({
          message: "Missing closing ')' in relation expression",
          line: this.lineNumber,
        });
      }
      this.consume();
      return inner;
    }

    if (tok.kind === "lbracket") {
      this.consume();
      while (this.pos < this.tokens.length) {
        const cur = this.peek();
        if (!cur) {
          throw new ModelParseError({
            message: "Unterminated '[' direct type restriction list",
            line: this.lineNumber,
          });
        }
        if (cur.kind === "rbracket") {
          this.consume();
          return { kind: "this" };
        }
        if (cur.kind === "comma") {
          this.consume();
          continue;
        }
        if (cur.kind !== "ident") {
          throw new ModelParseError({
            message: `Unexpected token '${cur.value}' inside type restriction list`,
            line: this.lineNumber,
          });
        }
        const item = this.consume();
        let conditionName: string | undefined;
        if (this.peek()?.kind === "ident" && this.peek()?.value === "with") {
          this.consume();
          const condTok = this.consume();
          if (condTok.kind !== "ident") {
            throw new ModelParseError({
              message: `Expected condition name after 'with'`,
              line: this.lineNumber,
            });
          }
          conditionName = condTok.value;
        }
        this.restrictions.push(parseRestrictionItem(item.value, conditionName, this.lineNumber));
      }
      throw new ModelParseError({
        message: "Unterminated '[' direct type restriction list",
        line: this.lineNumber,
      });
    }

    if (tok.kind === "ident") {
      const first = this.consume();
      if (this.peek()?.kind === "ident" && this.peek()?.value === "from") {
        this.consume();
        const tupleset = this.consume();
        if (tupleset.kind !== "ident") {
          throw new ModelParseError({
            message: "Expected tupleset relation name after 'from'",
            line: this.lineNumber,
          });
        }
        return { kind: "ttu", tupleset: tupleset.value, computedUserset: first.value };
      }
      return { kind: "computed", relation: first.value };
    }

    throw new ModelParseError({ message: `Unexpected token '${tok.value}'`, line: this.lineNumber });
  }
}

function stripComment(line: string): string {
  let inBracket = false;
  let inQuote: string | undefined;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i]!;
    if (inQuote) {
      if (ch === "\\") { i++; continue; }
      if (ch === inQuote) inQuote = undefined;
      continue;
    }
    if (ch === "'" || ch === '"') { inQuote = ch; continue; }
    if (ch === "[") inBracket = true;
    else if (ch === "]") inBracket = false;
    else if (ch === "#" && !inBracket && (i === 0 || /\s/.test(line[i - 1]!))) {
      return line.slice(0, i);
    }
  }
  return line;
}

function parseConditionParamType(raw: string, lineNumber: number): ConditionParamType {
  const trimmed = raw.trim();
  const lt = trimmed.indexOf("<");
  if (lt === -1) {
    if (!trimmed) {
      throw new ModelParseError({ message: "Empty condition parameter type", line: lineNumber });
    }
    return { typeName: trimmed };
  }
  const gt = trimmed.lastIndexOf(">");
  if (gt <= lt) {
    throw new ModelParseError({
      message: `Malformed generic parameter type '${raw}'`,
      line: lineNumber,
    });
  }
  const base = trimmed.slice(0, lt).trim();
  const inner = trimmed.slice(lt + 1, gt).trim();
  return { typeName: base, genericTypes: [parseConditionParamType(inner, lineNumber)] };
}

function parseConditionBlock(block: string, lineNumber: number): ConditionDef {
  const headerMatch = /^condition\s+([a-zA-Z_][a-zA-Z0-9_-]*)\s*\(([^)]*)\)\s*\{([\s\S]*)\}$/.exec(
    block.trim(),
  );
  if (!headerMatch) {
    throw new ModelParseError({
      message: `Invalid condition definition '${block.slice(0, 80)}'`,
      line: lineNumber,
    });
  }
  const name = headerMatch[1]!;
  const paramListStr = headerMatch[2]!.trim();
  const expression = headerMatch[3]!.trim();
  if (!expression) {
    throw new ModelParseError({
      message: `Condition '${name}' has an empty expression body`,
      line: lineNumber,
    });
  }

  const parameters: Record<string, ConditionParamType> = {};
  if (paramListStr.length > 0) {
    // Split on top-level commas (outside `<...>`)
    let depth = 0;
    let start = 0;
    const parts: string[] = [];
    for (let i = 0; i <= paramListStr.length; i++) {
      const ch = paramListStr[i];
      if (ch === "<") depth++;
      else if (ch === ">") depth--;
      else if ((ch === "," || i === paramListStr.length) && depth === 0) {
        parts.push(paramListStr.slice(start, i).trim());
        start = i + 1;
      }
    }
    for (const part of parts) {
      if (!part) continue;
      const colonIdx = part.indexOf(":");
      if (colonIdx <= 0) {
        throw new ModelParseError({
          message: `Invalid condition parameter '${part}' in condition '${name}'`,
          line: lineNumber,
        });
      }
      const pName = part.slice(0, colonIdx).trim();
      const pType = part.slice(colonIdx + 1).trim();
      parameters[pName] = parseConditionParamType(pType, lineNumber);
    }
  }

  return { name, parameters, expression };
}

/**
 * Parse an OpenFGA 1.1 DSL string (including named conditions and inline `$expression`)
 * into a Warded `AuthModel`.
 */
export function parseDsl(source: string): AuthModel {
  const rawLines = source.split(/\r?\n/);
  const types: { name: string; relations: RelationDef[] }[] = [];
  const conditions: Record<string, ConditionDef> = {};
  let currentType: { name: string; relations: RelationDef[] } | undefined;
  let inRelations = false;

  const logicalLines: { text: string; lineNumber: number }[] = [];
  let inCondition = false;
  let braceDepth = 0;

  for (let idx = 0; idx < rawLines.length; idx++) {
    const cleaned = stripComment(rawLines[idx]!).trim();
    if (!cleaned) continue;

    if (inCondition) {
      logicalLines[logicalLines.length - 1]!.text += "\n" + cleaned;
      for (const ch of cleaned) {
        if (ch === "{") braceDepth++;
        else if (ch === "}") braceDepth--;
      }
      if (braceDepth <= 0) inCondition = false;
      continue;
    }

    if (cleaned.startsWith("condition ")) {
      logicalLines.push({ text: cleaned, lineNumber: idx + 1 });
      braceDepth = 0;
      for (const ch of cleaned) {
        if (ch === "{") braceDepth++;
        else if (ch === "}") braceDepth--;
      }
      inCondition = braceDepth > 0 || !cleaned.includes("{");
      continue;
    }

    const isHeader =
      cleaned === "model" ||
      cleaned.startsWith("schema ") ||
      cleaned.startsWith("module ") ||
      cleaned.startsWith("type ") ||
      cleaned.startsWith("extend type ") ||
      cleaned === "relations" ||
      cleaned.startsWith("define ");

    if (
      !isHeader &&
      logicalLines.length > 0 &&
      logicalLines[logicalLines.length - 1]!.text.startsWith("define ")
    ) {
      logicalLines[logicalLines.length - 1]!.text += " " + cleaned;
    } else {
      logicalLines.push({ text: cleaned, lineNumber: idx + 1 });
    }
  }

  for (const { text, lineNumber } of logicalLines) {
    if (text === "model") continue;
    if (text.startsWith("module ")) continue;
    if (text.startsWith("schema ")) {
      const version = text.slice("schema ".length).trim();
      if (version !== "1.1" && version !== "1.2") {
        throw new ModelParseError({
          message: `Unsupported schema version '${version}' (expected 1.1 or 1.2)`,
          line: lineNumber,
        });
      }
      continue;
    }
    if (text.startsWith("condition ")) {
      const cond = parseConditionBlock(text, lineNumber);
      conditions[cond.name] = cond;
      currentType = undefined;
      inRelations = false;
      continue;
    }
    if (text.startsWith("type ")) {
      const name = text.slice("type ".length).trim();
      if (!name || /\s/.test(name)) {
        throw new ModelParseError({
          message: `Invalid type declaration '${text}'`,
          line: lineNumber,
        });
      }
      currentType = { name, relations: [] };
      types.push(currentType);
      inRelations = false;
      continue;
    }
    if (text === "relations") {
      if (!currentType) {
        throw new ModelParseError({
          message: "'relations' block must appear inside a type declaration",
          line: lineNumber,
        });
      }
      inRelations = true;
      continue;
    }
    if (text.startsWith("define ")) {
      if (!currentType || !inRelations) {
        throw new ModelParseError({
          message: "'define' must appear inside a type's 'relations' block",
          line: lineNumber,
        });
      }
      const rest = text.slice("define ".length);
      const colonIdx = rest.indexOf(":");
      if (colonIdx <= 0) {
        throw new ModelParseError({
          message: `Invalid relation definition '${text}'`,
          line: lineNumber,
        });
      }
      const relName = rest.slice(0, colonIdx).trim();
      const exprText = rest.slice(colonIdx + 1).trim();
      if (!relName || !exprText) {
        throw new ModelParseError({
          message: `Incomplete relation definition '${text}'`,
          line: lineNumber,
        });
      }
      const tokens = tokenizeExpr(exprText, lineNumber);
      const parser = new ExprParser(tokens, lineNumber);
      const rewrite = parser.parse();
      currentType.relations.push({
        name: relName,
        rewrite,
        directRestrictions: parser.restrictions,
      });
      continue;
    }

    throw new ModelParseError({
      message: `Unrecognized DSL statement '${text}'`,
      line: lineNumber,
    });
  }

  return Object.keys(conditions).length > 0
    ? { types: types as readonly TypeDef[], conditions }
    : { types: types as readonly TypeDef[] };
}

export const parseDslEffect = (source: string): Effect.Effect<AuthModel, ModelParseError> =>
  Effect.try({
    try: () => parseDsl(source),
    catch: (err) =>
      err instanceof ModelParseError ? err : new ModelParseError({ message: String(err) }),
  });

/* -------------------------------------------------------------------------- */
/*  OpenFGA 1.1 DSL Serializer (`formatDsl`)                                  */
/* -------------------------------------------------------------------------- */

const formatParamType = (pt: ConditionParamType): string =>
  pt.genericTypes && pt.genericTypes.length > 0
    ? `${pt.typeName}<${pt.genericTypes.map(formatParamType).join(", ")}>`
    : pt.typeName;

const formatRestriction = (r: DirectRestriction): string => {
  const base =
    r.kind === "direct"
      ? r.typeName
      : r.kind === "wildcard"
        ? `${r.typeName}:*`
        : `${r.typeName}#${r.relation}`;
  return r.conditionName ? `${base} with ${r.conditionName}` : base;
};

const formatExpr = (e: UsersetExpr, restrictions: readonly DirectRestriction[], nested = false): string => {
  switch (e.kind) {
    case "this":
      return `[${restrictions.map(formatRestriction).join(", ")}]`;
    case "computed":
      return e.relation;
    case "ttu":
      return `${e.computedUserset} from ${e.tupleset}`;
    case "union": {
      const s = `${formatExpr(e.lhs, restrictions, true)} or ${formatExpr(e.rhs, restrictions, true)}`;
      return nested ? `(${s})` : s;
    }
    case "intersection": {
      const s = `${formatExpr(e.lhs, restrictions, true)} and ${formatExpr(e.rhs, restrictions, true)}`;
      return nested ? `(${s})` : s;
    }
    case "exclusion": {
      const s = `${formatExpr(e.base, restrictions, true)} but not ${formatExpr(e.subtract, restrictions, true)}`;
      return nested ? `(${s})` : s;
    }
  }
};

export function formatDsl(model: AuthModel): string {
  const lines: string[] = ["model", "  schema 1.1"];
  for (const td of model.types) {
    lines.push("", `type ${td.name}`);
    if (td.relations.length > 0) {
      lines.push("  relations");
      for (const rd of td.relations) {
        lines.push(`    define ${rd.name}: ${formatExpr(rd.rewrite, rd.directRestrictions)}`);
      }
    }
  }
  if (model.conditions) {
    for (const cond of Object.values(model.conditions)) {
      const params = Object.entries(cond.parameters)
        .map(([k, v]) => `${k}: ${formatParamType(v)}`)
        .join(", ");
      lines.push("", `condition ${cond.name}(${params}) {`, `  ${cond.expression}`, "}");
    }
  }
  return lines.join("\n") + "\n";
}

/* -------------------------------------------------------------------------- */
/*  OpenFGA 1.1 JSON AuthorizationModel <-> Warded AuthModel                  */
/* -------------------------------------------------------------------------- */

export interface OpenFgaUsersetJson {
  readonly this?: Record<string, never>;
  readonly computedUserset?: { readonly relation: string };
  readonly tupleToUserset?: {
    readonly tupleset: { readonly relation: string };
    readonly computedUserset: { readonly relation: string };
  };
  readonly union?: { readonly child: readonly OpenFgaUsersetJson[] };
  readonly intersection?: { readonly child: readonly OpenFgaUsersetJson[] };
  readonly difference?: {
    readonly base: OpenFgaUsersetJson;
    readonly subtract: OpenFgaUsersetJson;
  };
}

export interface OpenFgaRelationReferenceJson {
  readonly type: string;
  readonly relation?: string;
  readonly wildcard?: Record<string, never>;
  readonly condition?: string;
}

export interface OpenFgaAuthorizationModelJson {
  readonly schema_version: "1.1";
  readonly type_definitions: readonly {
    readonly type: string;
    readonly relations?: Readonly<Record<string, OpenFgaUsersetJson>>;
    readonly metadata?: {
      readonly relations?: Readonly<
        Record<string, { readonly directly_related_user_types?: readonly OpenFgaRelationReferenceJson[] }>
      >;
    };
  }[];
  readonly conditions?: Readonly<
    Record<
      string,
      {
        readonly name: string;
        readonly expression: string;
        readonly parameters?: Readonly<
          Record<
            string,
            {
              readonly type_name: string;
              readonly generic_types?: readonly { readonly type_name: string }[];
            }
          >
        >;
      }
    >
  >;
}

const exprToOpenFgaJson = (e: UsersetExpr): OpenFgaUsersetJson => {
  switch (e.kind) {
    case "this":
      return { this: {} };
    case "computed":
      return { computedUserset: { relation: e.relation } };
    case "ttu":
      return {
        tupleToUserset: {
          tupleset: { relation: e.tupleset },
          computedUserset: { relation: e.computedUserset },
        },
      };
    case "union":
      return { union: { child: [exprToOpenFgaJson(e.lhs), exprToOpenFgaJson(e.rhs)] } };
    case "intersection":
      return { intersection: { child: [exprToOpenFgaJson(e.lhs), exprToOpenFgaJson(e.rhs)] } };
    case "exclusion":
      return {
        difference: {
          base: exprToOpenFgaJson(e.base),
          subtract: exprToOpenFgaJson(e.subtract),
        },
      };
  }
};

const openFgaJsonToExpr = (u: OpenFgaUsersetJson): UsersetExpr => {
  if (u.this !== undefined) return { kind: "this" };
  if (u.computedUserset) return { kind: "computed", relation: u.computedUserset.relation };
  if (u.tupleToUserset) {
    return {
      kind: "ttu",
      tupleset: u.tupleToUserset.tupleset.relation,
      computedUserset: u.tupleToUserset.computedUserset.relation,
    };
  }
  if (u.union && u.union.child.length > 0) {
    return u.union.child
      .map(openFgaJsonToExpr)
      .reduce((lhs, rhs) => ({ kind: "union", lhs, rhs }));
  }
  if (u.intersection && u.intersection.child.length > 0) {
    return u.intersection.child
      .map(openFgaJsonToExpr)
      .reduce((lhs, rhs) => ({ kind: "intersection", lhs, rhs }));
  }
  if (u.difference) {
    return {
      kind: "exclusion",
      base: openFgaJsonToExpr(u.difference.base),
      subtract: openFgaJsonToExpr(u.difference.subtract),
    };
  }
  throw new ModelParseError({ message: `Unrecognized OpenFGA JSON userset: ${JSON.stringify(u)}` });
};

const toFgaParamTypeName = (t: string): string => `TYPE_NAME_${t.toUpperCase()}`;
const fromFgaParamTypeName = (t: string): string =>
  t.startsWith("TYPE_NAME_") ? t.slice("TYPE_NAME_".length).toLowerCase() : t.toLowerCase();

export function toOpenFgaJson(model: AuthModel): OpenFgaAuthorizationModelJson {
  const type_definitions = model.types.map((td) => {
    const relations: Record<string, OpenFgaUsersetJson> = {};
    const metaRelations: Record<string, { directly_related_user_types: OpenFgaRelationReferenceJson[] }> = {};
    for (const rd of td.relations) {
      relations[rd.name] = exprToOpenFgaJson(rd.rewrite);
      metaRelations[rd.name] = {
        directly_related_user_types: rd.directRestrictions.map((r) => {
          const base: OpenFgaRelationReferenceJson =
            r.kind === "direct"
              ? { type: r.typeName, ...(r.conditionName ? { condition: r.conditionName } : {}) }
              : r.kind === "wildcard"
                ? { type: r.typeName, wildcard: {}, ...(r.conditionName ? { condition: r.conditionName } : {}) }
                : {
                    type: r.typeName,
                    relation: r.relation,
                    ...(r.conditionName ? { condition: r.conditionName } : {}),
                  };
          return base;
        }),
      };
    }
    return td.relations.length > 0
      ? { type: td.name, relations, metadata: { relations: metaRelations } }
      : { type: td.name };
  });

  if (!model.conditions || Object.keys(model.conditions).length === 0) {
    return { schema_version: "1.1", type_definitions };
  }

  const conditions: Record<
    string,
    {
      name: string;
      expression: string;
      parameters: Record<string, { type_name: string; generic_types?: { type_name: string }[] }>;
    }
  > = {};
  for (const [k, cond] of Object.entries(model.conditions)) {
    const params: Record<string, { type_name: string; generic_types?: { type_name: string }[] }> = {};
    for (const [pk, pt] of Object.entries(cond.parameters)) {
      params[pk] = {
        type_name: toFgaParamTypeName(pt.typeName),
        ...(pt.genericTypes
          ? { generic_types: pt.genericTypes.map((g) => ({ type_name: toFgaParamTypeName(g.typeName) })) }
          : {}),
      };
    }
    conditions[k] = { name: cond.name, expression: cond.expression, parameters: params };
  }

  return { schema_version: "1.1", type_definitions, conditions };
}

export function fromOpenFgaJson(json: OpenFgaAuthorizationModelJson): AuthModel {
  const types: TypeDef[] = json.type_definitions.map((td) => {
    const relations: RelationDef[] = [];
    for (const [relName, userset] of Object.entries(td.relations ?? {})) {
      const rawRefs = td.metadata?.relations?.[relName]?.directly_related_user_types ?? [];
      const directRestrictions: DirectRestriction[] = rawRefs.map((ref) => {
        const cond = ref.condition ? { conditionName: ref.condition } : {};
        if (ref.wildcard !== undefined) {
          return { kind: "wildcard", typeName: ref.type, ...cond };
        }
        if (ref.relation !== undefined) {
          return { kind: "userset", typeName: ref.type, relation: ref.relation, ...cond };
        }
        return { kind: "direct", typeName: ref.type, ...cond };
      });
      relations.push({
        name: relName,
        rewrite: openFgaJsonToExpr(userset),
        directRestrictions,
      });
    }
    return { name: td.type, relations };
  });

  if (!json.conditions || Object.keys(json.conditions).length === 0) {
    return { types };
  }

  const conditions: Record<string, ConditionDef> = {};
  for (const [k, c] of Object.entries(json.conditions)) {
    const parameters: Record<string, ConditionParamType> = {};
    for (const [pk, pt] of Object.entries(c.parameters ?? {})) {
      parameters[pk] = {
        typeName: fromFgaParamTypeName(pt.type_name),
        ...(pt.generic_types
          ? { genericTypes: pt.generic_types.map((g) => ({ typeName: fromFgaParamTypeName(g.type_name) })) }
          : {}),
      };
    }
    conditions[k] = { name: c.name, expression: c.expression, parameters };
  }

  return { types, conditions };
}

/* -------------------------------------------------------------------------- */
/*  Authorization Model Semantic Validator                                    */
/* -------------------------------------------------------------------------- */

export function validateModel(model: AuthModel): readonly string[] {
  const issues: string[] = [];
  const typeMap = new Map<string, Map<string, RelationDef>>();

  for (const td of model.types) {
    if (typeMap.has(td.name)) {
      issues.push(`Duplicate type '${td.name}'`);
      continue;
    }
    const relMap = new Map<string, RelationDef>();
    for (const rd of td.relations) {
      if (relMap.has(rd.name)) {
        issues.push(`Duplicate relation '${td.name}#${rd.name}'`);
        continue;
      }
      relMap.set(rd.name, rd);
    }
    typeMap.set(td.name, relMap);
  }

  const walkExpr = (typeName: string, relName: string, e: UsersetExpr) => {
    const rels = typeMap.get(typeName)!;
    switch (e.kind) {
      case "this":
        return;
      case "computed":
        if (!rels.has(e.relation)) {
          issues.push(`Relation '${typeName}#${relName}' references undefined computed relation '${e.relation}'`);
        }
        return;
      case "ttu": {
        const tuplesetDef = rels.get(e.tupleset);
        if (!tuplesetDef) {
          issues.push(`Relation '${typeName}#${relName}' references undefined tupleset '${e.tupleset}'`);
        } else if (tuplesetDef.rewrite.kind !== "this") {
          issues.push(`Tupleset '${typeName}#${e.tupleset}' must be directly assignable`);
        }
        return;
      }
      case "union":
      case "intersection":
        walkExpr(typeName, relName, e.lhs);
        walkExpr(typeName, relName, e.rhs);
        return;
      case "exclusion":
        walkExpr(typeName, relName, e.base);
        walkExpr(typeName, relName, e.subtract);
        return;
    }
  };

  for (const td of model.types) {
    for (const rd of td.relations) {
      walkExpr(td.name, rd.name, rd.rewrite);
      for (const r of rd.directRestrictions) {
        if (!typeMap.has(r.typeName)) {
          issues.push(`Relation '${td.name}#${rd.name}' references undefined type '${r.typeName}'`);
        } else if (r.kind === "userset" && !typeMap.get(r.typeName)!.has(r.relation)) {
          issues.push(
            `Relation '${td.name}#${rd.name}' references undefined userset '${r.typeName}#${r.relation}'`,
          );
        }
        if (
          r.conditionName !== undefined &&
          r.conditionName !== "$expression" &&
          !(model.conditions && r.conditionName in model.conditions)
        ) {
          issues.push(
            `Relation '${td.name}#${rd.name}' references undefined condition '${r.conditionName}'`,
          );
        }
      }
    }
  }

  return issues;
}

export const validateModelEffect = (model: AuthModel): Effect.Effect<AuthModel, ModelValidationError> => {
  const issues = validateModel(model);
  return issues.length === 0
    ? Effect.succeed(model)
    : Effect.fail(
        new ModelValidationError({
          message: `Invalid authorization model: ${issues[0]}`,
          issues,
        }),
      );
};

/* -------------------------------------------------------------------------- */
/*  OpenFGA 1.2 Modular Models (`module ...` + `extend type ...`)             */
/* -------------------------------------------------------------------------- */

function parseModularFragment(source: string): {
  readonly baseTypes: readonly TypeDef[];
  readonly extensions: readonly TypeDef[];
  readonly conditions: Readonly<Record<string, ConditionDef>>;
} {
  // Separate `extend type X` blocks from regular `type X` blocks before parsing via `parseDsl`
  const lines = source.split(/\r?\n/);
  const baseLines: string[] = [];
  const extLines: string[] = [];
  let target: string[] = baseLines;
  let inCond = false;
  let braceDepth = 0;

  for (const rawLine of lines) {
    const cleaned = stripComment(rawLine).trim();
    if (!cleaned) continue;
    if (inCond) {
      baseLines.push(rawLine);
      for (const ch of cleaned) {
        if (ch === "{") braceDepth++;
        else if (ch === "}") braceDepth--;
      }
      if (braceDepth <= 0) inCond = false;
      continue;
    }
    if (cleaned.startsWith("condition ")) {
      baseLines.push(rawLine);
      braceDepth = 0;
      for (const ch of cleaned) {
        if (ch === "{") braceDepth++;
        else if (ch === "}") braceDepth--;
      }
      inCond = braceDepth > 0 || !cleaned.includes("{");
      target = baseLines;
      continue;
    }
    if (cleaned === "model" || cleaned.startsWith("schema ") || cleaned.startsWith("module ")) {
      baseLines.push(rawLine);
      continue;
    }
    if (cleaned.startsWith("extend type ")) {
      extLines.push("type " + cleaned.slice("extend type ".length).trim());
      target = extLines;
      continue;
    }
    if (cleaned.startsWith("type ")) {
      baseLines.push(rawLine);
      target = baseLines;
      continue;
    }
    target.push(rawLine);
  }

  const baseModel = parseDsl(baseLines.join("\n"));
  const extModel = extLines.length > 0 ? parseDsl("model\n  schema 1.2\n" + extLines.join("\n")) : { types: [] };
  return {
    baseTypes: baseModel.types,
    extensions: extModel.types,
    conditions: baseModel.conditions ?? {},
  };
}

/**
 * Compose multiple OpenFGA 1.2 modular `.fga` files (`module ...`, `type ...`, `extend type ...`)
 * into a single unified `AuthModel`.
 */
export function composeModularDsl(sources: readonly string[]): AuthModel {
  const typeMap = new Map<string, { name: string; relations: RelationDef[] }>();
  const orderedTypes: { name: string; relations: RelationDef[] }[] = [];
  const extensions: TypeDef[] = [];
  const conditions: Record<string, ConditionDef> = {};

  for (const src of sources) {
    const frag = parseModularFragment(src);
    for (const td of frag.baseTypes) {
      if (typeMap.has(td.name)) {
        throw new ModelParseError({
          message: `Duplicate base type '${td.name}' across modular DSL files (use 'extend type ${td.name}')`,
        });
      }
      const entry = { name: td.name, relations: [...td.relations] };
      typeMap.set(td.name, entry);
      orderedTypes.push(entry);
    }
    extensions.push(...frag.extensions);
    for (const [k, cond] of Object.entries(frag.conditions)) {
      if (k in conditions) {
        throw new ModelParseError({
          message: `Duplicate condition '${k}' across modular DSL files`,
        });
      }
      conditions[k] = cond;
    }
  }

  for (const ext of extensions) {
    const base = typeMap.get(ext.name);
    if (!base) {
      throw new ModelParseError({
        message: `Cannot extend undeclared type '${ext.name}'`,
      });
    }
    const existingRels = new Set(base.relations.map((r) => r.name));
    for (const rd of ext.relations) {
      if (existingRels.has(rd.name)) {
        throw new ModelParseError({
          message: `Duplicate relation '${ext.name}#${rd.name}' in 'extend type ${ext.name}'`,
        });
      }
      existingRels.add(rd.name);
      base.relations.push(rd);
    }
  }

  return Object.keys(conditions).length > 0
    ? { types: orderedTypes, conditions }
    : { types: orderedTypes };
}

export const composeModularDslEffect = (
  sources: readonly string[],
): Effect.Effect<AuthModel, ModelParseError | ModelValidationError> =>
  Effect.try({
    try: () => composeModularDsl(sources),
    catch: (err) =>
      err instanceof ModelParseError ? err : new ModelParseError({ message: String(err) }),
  }).pipe(Effect.flatMap(validateModelEffect));
