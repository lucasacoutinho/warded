import type { AuthModel, CondEval, ConditionDef, ConditionParamType, CondOutcome, Tuple } from "./types.ts";

/* -------------------------------------------------------------------------- */
/*  Tagged CEL runtime values                                                 */
/* -------------------------------------------------------------------------- */

const CEL_TAG = Symbol("warded.cel.tag");

interface CelTimestamp {
  readonly [CEL_TAG]: "timestamp";
  readonly ms: number;
}

interface CelDuration {
  readonly [CEL_TAG]: "duration";
  readonly ms: number;
}

interface CelIpAddress {
  readonly [CEL_TAG]: "ipaddress";
  readonly raw: string;
  readonly version: 4 | 6;
  readonly bits: bigint;
  readonly v4?: number;
}

interface CelMap {
  readonly [key: string]: CelValue;
}

type CelValue =
  | boolean
  | number
  | string
  | null
  | CelTimestamp
  | CelDuration
  | CelIpAddress
  | readonly CelValue[]
  | CelMap;

const isCelTimestamp = (v: unknown): v is CelTimestamp =>
  typeof v === "object" && v !== null && (v as Record<symbol, unknown>)[CEL_TAG] === "timestamp";

const isCelDuration = (v: unknown): v is CelDuration =>
  typeof v === "object" && v !== null && (v as Record<symbol, unknown>)[CEL_TAG] === "duration";

const isCelIpAddress = (v: unknown): v is CelIpAddress =>
  typeof v === "object" && v !== null && (v as Record<symbol, unknown>)[CEL_TAG] === "ipaddress";

const isCelMap = (v: unknown): v is CelMap =>
  typeof v === "object" &&
  v !== null &&
  !Array.isArray(v) &&
  !isCelTimestamp(v) &&
  !isCelDuration(v) &&
  !isCelIpAddress(v);

const makeCelTimestamp = (ms: number): CelTimestamp => ({ [CEL_TAG]: "timestamp", ms });
const makeCelDuration = (ms: number): CelDuration => ({ [CEL_TAG]: "duration", ms });

class CelEvalError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CelEvalError";
  }
}

/* -------------------------------------------------------------------------- */
/*  IPv4 / IPv6 + CIDR + Timestamp + Duration parsers                         */
/* -------------------------------------------------------------------------- */

function parseIpv4(raw: string): number | undefined {
  const len = raw.length;
  if (len < 7 || len > 15) return undefined;
  let value = 0;
  let octet = 0;
  let digits = 0;
  let dots = 0;
  for (let i = 0; i < len; i++) {
    const code = raw.charCodeAt(i);
    if (code >= 48 && code <= 57) {
      octet = octet * 10 + (code - 48);
      digits++;
      if (digits > 3 || octet > 255) return undefined;
    } else if (code === 46) {
      if (digits === 0 || dots >= 3) return undefined;
      value = ((value << 8) | octet) >>> 0;
      octet = 0;
      digits = 0;
      dots++;
    } else {
      return undefined;
    }
  }
  if (dots !== 3 || digits === 0) return undefined;
  return ((value << 8) | octet) >>> 0;
}

function parseIpv6(raw: string): bigint | undefined {
  const halves = raw.split("::");
  if (halves.length > 2) return undefined;
  const parseGroup = (segment: string): number[] | undefined => {
    if (!segment) return [];
    const groups = segment.split(":");
    const out: number[] = [];
    for (let i = 0; i < groups.length; i++) {
      const g = groups[i]!;
      if (g.includes(".") && i === groups.length - 1) {
        const v4 = parseIpv4(g);
        if (v4 === undefined) return undefined;
        out.push((v4 >>> 16) & 0xffff, v4 & 0xffff);
      } else {
        if (!/^[0-9a-fA-F]{1,4}$/.test(g)) return undefined;
        out.push(parseInt(g, 16));
      }
    }
    return out;
  };
  const left = parseGroup(halves[0]!);
  if (!left) return undefined;
  let words: number[];
  if (halves.length === 2) {
    const right = parseGroup(halves[1]!);
    if (!right) return undefined;
    const missing = 8 - (left.length + right.length);
    if (missing < 0) return undefined;
    words = [...left, ...Array<number>(missing).fill(0), ...right];
  } else {
    if (left.length !== 8) return undefined;
    words = left;
  }
  let bits = 0n;
  for (const w of words) {
    bits = (bits << 16n) | BigInt(w);
  }
  return bits;
}

const MAX_REGEX_PATTERN_LENGTH = 512;
const MAX_REGEX_SUBJECT_LENGTH = 4096;

/**
 * Static linear-time regex guard rejecting constructs that trigger exponential
 * backtracking in JavaScript's RegExp engine (nested quantifiers, lookarounds,
 * backreferences, and oversized patterns).
 */
function assertSafeRegexPattern(pattern: string): void {
  if (pattern.length > MAX_REGEX_PATTERN_LENGTH) {
    throw new CelEvalError(`Regex pattern exceeds maximum length (${MAX_REGEX_PATTERN_LENGTH})`);
  }

  interface GroupFrame {
    hasQuantifier: boolean;
    hasAlternation: boolean;
  }

  const stack: GroupFrame[] = [{ hasQuantifier: false, hasAlternation: false }];
  let inCharClass = false;
  let lastAtomWasQuantified = false;
  let lastGroupFrame: GroupFrame | undefined;

  const isQuantifierStart = (ch: string): boolean =>
    ch === "*" || ch === "+" || ch === "?" || ch === "{";

  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i]!;
    if (ch === "\\") {
      const next = pattern[i + 1];
      if (next === undefined) {
        throw new CelEvalError("Invalid regex pattern: trailing backslash");
      }
      if (!inCharClass && ((next >= "1" && next <= "9") || next === "k")) {
        throw new CelEvalError("Regex backreferences are not permitted in CEL matches()");
      }
      lastAtomWasQuantified = false;
      lastGroupFrame = undefined;
      i++;
      continue;
    }

    if (inCharClass) {
      if (ch === "]") {
        inCharClass = false;
        lastAtomWasQuantified = false;
        lastGroupFrame = undefined;
      }
      continue;
    }

    if (ch === "[") {
      inCharClass = true;
      lastAtomWasQuantified = false;
      lastGroupFrame = undefined;
      continue;
    }

    if (ch === "(") {
      if (pattern[i + 1] === "?") {
        const after = pattern[i + 2];
        if (after === "=" || after === "!" || after === "<") {
          throw new CelEvalError("Regex lookarounds are not permitted in CEL matches()");
        }
      }
      stack.push({ hasQuantifier: false, hasAlternation: false });
      lastAtomWasQuantified = false;
      lastGroupFrame = undefined;
      continue;
    }

    if (ch === ")") {
      if (stack.length <= 1) {
        throw new CelEvalError("Invalid regex pattern: unmatched ')'");
      }
      const closed = stack.pop()!;
      const parent = stack[stack.length - 1]!;
      if (closed.hasQuantifier) parent.hasQuantifier = true;
      lastGroupFrame = closed;
      lastAtomWasQuantified = false;
      continue;
    }

    if (ch === "|") {
      stack[stack.length - 1]!.hasAlternation = true;
      lastAtomWasQuantified = false;
      lastGroupFrame = undefined;
      continue;
    }

    if (isQuantifierStart(ch)) {
      let isBoundedExact = false;
      if (ch === "{") {
        const close = pattern.indexOf("}", i + 1);
        if (close === -1) {
          lastAtomWasQuantified = false;
          lastGroupFrame = undefined;
          continue;
        }
        const body = pattern.slice(i + 1, close);
        if (!/^\d+(?:,\d*)?$/.test(body)) {
          lastAtomWasQuantified = false;
          lastGroupFrame = undefined;
          continue;
        }
        isBoundedExact = !body.includes(",");
        i = close;
      }
      if (pattern[i + 1] === "?") {
        i++;
      }
      if (lastAtomWasQuantified) {
        throw new CelEvalError("Nested or adjacent regex quantifiers are not permitted in CEL matches()");
      }
      if (
        lastGroupFrame !== undefined &&
        (lastGroupFrame.hasQuantifier || (!isBoundedExact && lastGroupFrame.hasAlternation))
      ) {
        throw new CelEvalError("Potentially backtracking nested regex group is not permitted in CEL matches()");
      }
      stack[stack.length - 1]!.hasQuantifier = true;
      lastAtomWasQuantified = true;
      lastGroupFrame = undefined;
      continue;
    }

    lastAtomWasQuantified = false;
    lastGroupFrame = undefined;
  }
}

const regexCache = new Map<string, RegExp>();

function getCachedRegExp(pattern: string): RegExp {
  let re = regexCache.get(pattern);
  if (!re) {
    assertSafeRegexPattern(pattern);
    try {
      re = new RegExp(pattern);
    } catch (err) {
      throw new CelEvalError(
        `Invalid regex pattern '${pattern}': ${err instanceof Error ? err.message : String(err)}`,
      );
    }
    if (regexCache.size > 512) regexCache.clear();
    regexCache.set(pattern, re);
  }
  return re;
}

const ipCache = new Map<string, CelIpAddress>();

export function parseIpAddress(raw: string): CelIpAddress {
  const cached = ipCache.get(raw);
  if (cached) return cached;
  const v4 = parseIpv4(raw);
  if (v4 !== undefined) {
    const res: CelIpAddress = { [CEL_TAG]: "ipaddress", raw, version: 4, bits: BigInt(v4), v4 };
    if (ipCache.size > 2048) ipCache.clear();
    ipCache.set(raw, res);
    return res;
  }
  const v6 = parseIpv6(raw);
  if (v6 !== undefined) {
    const res: CelIpAddress = { [CEL_TAG]: "ipaddress", raw, version: 6, bits: v6 };
    if (ipCache.size > 2048) ipCache.clear();
    ipCache.set(raw, res);
    return res;
  }
  throw new CelEvalError(`Invalid IP address '${raw}'`);
}

type ParsedCidr =
  | { readonly version: 4; readonly prefix: number; readonly mask32: number; readonly maskedNet32: number }
  | { readonly version: 6; readonly prefix: number; readonly shift: bigint; readonly maskedNet: bigint };

const cidrCache = new Map<string, ParsedCidr>();

function parseCidrCached(cidrRaw: string): ParsedCidr {
  const cached = cidrCache.get(cidrRaw);
  if (cached) return cached;
  const slashIdx = cidrRaw.indexOf("/");
  if (slashIdx <= 0) {
    throw new CelEvalError(`Invalid CIDR '${cidrRaw}'`);
  }
  const addrPart = cidrRaw.slice(0, slashIdx);
  const prefixStr = cidrRaw.slice(slashIdx + 1);
  if (prefixStr.length === 0) {
    throw new CelEvalError(`Invalid CIDR prefix length '${prefixStr}'`);
  }
  let prefix = 0;
  for (let i = 0; i < prefixStr.length; i++) {
    const code = prefixStr.charCodeAt(i);
    if (code < 48 || code > 57) {
      throw new CelEvalError(`Invalid CIDR prefix length '${prefixStr}'`);
    }
    prefix = prefix * 10 + (code - 48);
  }
  const net = parseIpAddress(addrPart);
  let parsed: ParsedCidr;
  if (net.version === 4) {
    if (prefix < 0 || prefix > 32) {
      throw new CelEvalError(`CIDR prefix /${prefix} out of range for IPv4`);
    }
    const mask32 = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
    parsed = { version: 4, prefix, mask32, maskedNet32: ((net.v4! & mask32) >>> 0) };
  } else {
    if (prefix < 0 || prefix > 128) {
      throw new CelEvalError(`CIDR prefix /${prefix} out of range for IPv6`);
    }
    const shift = BigInt(128 - prefix);
    parsed = { version: 6, prefix, shift, maskedNet: prefix === 0 ? 0n : net.bits >> shift };
  }
  if (cidrCache.size > 2048) cidrCache.clear();
  cidrCache.set(cidrRaw, parsed);
  return parsed;
}

function ipInCidr(ip: CelIpAddress, cidrRaw: string): boolean {
  const cidr = parseCidrCached(cidrRaw);
  if (cidr.version !== ip.version) return false;
  if (cidr.prefix === 0) return true;
  if (cidr.version === 4) {
    return ((ip.v4! & cidr.mask32) >>> 0) === cidr.maskedNet32;
  }
  return (ip.bits >> cidr.shift) === cidr.maskedNet;
}

const timestampCache = new Map<string, CelTimestamp>();

const RFC3339_TIMESTAMP_RE =
  /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|z|[+-]\d{2}:\d{2})$/;

export function parseTimestamp(raw: string): CelTimestamp {
  if (typeof raw !== "string") {
    throw new CelEvalError(`Invalid RFC3339 timestamp '${String(raw)}'`);
  }
  const cached = timestampCache.get(raw);
  if (cached) return cached;
  if (!RFC3339_TIMESTAMP_RE.test(raw)) {
    throw new CelEvalError(`Invalid RFC3339 timestamp '${raw}' (explicit timezone required)`);
  }
  const ms = Date.parse(raw);
  if (!Number.isFinite(ms)) {
    throw new CelEvalError(`Invalid timestamp '${raw}'`);
  }
  const ts: CelTimestamp = makeCelTimestamp(ms);
  if (timestampCache.size > 2048) timestampCache.clear();
  timestampCache.set(raw, ts);
  return ts;
}

export function parseDuration(raw: string): CelDuration {
  if (typeof raw !== "string" || raw.length === 0) {
    throw new CelEvalError(`Invalid duration '${String(raw)}'`);
  }
  let s = raw.trim();
  let sign = 1;
  if (s.startsWith("-")) {
    sign = -1;
    s = s.slice(1);
  } else if (s.startsWith("+")) {
    s = s.slice(1);
  }
  const regex = /(\d+(?:\.\d+)?)(ns|us|µs|ms|s|m|h)/g;
  let totalMs = 0;
  let matchedLen = 0;
  for (const match of s.matchAll(regex)) {
    matchedLen += match[0].length;
    const val = Number(match[1]);
    const unit = match[2];
    if (unit === "h") totalMs += val * 3_600_000;
    else if (unit === "m") totalMs += val * 60_000;
    else if (unit === "s") totalMs += val * 1_000;
    else if (unit === "ms") totalMs += val;
    else if (unit === "us" || unit === "µs") totalMs += val / 1_000;
    else if (unit === "ns") totalMs += val / 1_000_000;
  }
  if (matchedLen !== s.length || matchedLen === 0) {
    throw new CelEvalError(`Invalid duration '${raw}'`);
  }
  return makeCelDuration(sign * totalMs);
}

/* -------------------------------------------------------------------------- */
/*  CEL Lexer & AST Parser                                                    */
/* -------------------------------------------------------------------------- */

type CelTokenKind =
  | "number"
  | "string"
  | "ident"
  | "op"
  | "lparen"
  | "rparen"
  | "lbracket"
  | "rbracket"
  | "lbrace"
  | "rbrace"
  | "dot"
  | "comma"
  | "colon"
  | "question"
  | "eof";

interface CelToken {
  readonly kind: CelTokenKind;
  readonly value: string;
}

const TWO_CHAR_OPS = new Set(["==", "!=", "<=", ">=", "&&", "||"]);
const ONE_CHAR_OPS = new Set(["<", ">", "+", "-", "*", "/", "%", "!"]);

function tokenizeCel(src: string): CelToken[] {
  const tokens: CelToken[] = [];
  let i = 0;
  while (i < src.length) {
    const ch = src[i]!;
    if (/\s/.test(ch)) {
      i++;
      continue;
    }
    if (ch === "'" || ch === '"') {
      const quote = ch;
      i++;
      let out = "";
      let closed = false;
      while (i < src.length) {
        const c = src[i]!;
        if (c === "\\") {
          i++;
          if (i >= src.length) throw new CelEvalError("Unterminated escape in string literal");
          const esc = src[i]!;
          if (esc === "n") out += "\n";
          else if (esc === "t") out += "\t";
          else if (esc === "r") out += "\r";
          else out += esc;
          i++;
        } else if (c === quote) {
          i++;
          closed = true;
          break;
        } else {
          out += c;
          i++;
        }
      }
      if (!closed) throw new CelEvalError("Unterminated string literal");
      tokens.push({ kind: "string", value: out });
      continue;
    }
    if (/\d/.test(ch)) {
      const start = i;
      while (i < src.length && /[\d.eE+-]/.test(src[i]!)) {
        if ((src[i] === "+" || src[i] === "-") && src[i - 1] !== "e" && src[i - 1] !== "E") {
          break;
        }
        i++;
      }
      if (src[i] === "u" || src[i] === "U") i++;
      tokens.push({ kind: "number", value: src.slice(start, i) });
      continue;
    }
    if (/[a-zA-Z_$]/.test(ch)) {
      const start = i;
      while (i < src.length && /[a-zA-Z0-9_$]/.test(src[i]!)) i++;
      tokens.push({ kind: "ident", value: src.slice(start, i) });
      continue;
    }
    const two = src.slice(i, i + 2);
    if (TWO_CHAR_OPS.has(two)) {
      tokens.push({ kind: "op", value: two });
      i += 2;
      continue;
    }
    if (ONE_CHAR_OPS.has(ch)) {
      tokens.push({ kind: "op", value: ch });
      i++;
      continue;
    }
    if (ch === "(") { tokens.push({ kind: "lparen", value: ch }); i++; continue; }
    if (ch === ")") { tokens.push({ kind: "rparen", value: ch }); i++; continue; }
    if (ch === "[") { tokens.push({ kind: "lbracket", value: ch }); i++; continue; }
    if (ch === "]") { tokens.push({ kind: "rbracket", value: ch }); i++; continue; }
    if (ch === "{") { tokens.push({ kind: "lbrace", value: ch }); i++; continue; }
    if (ch === "}") { tokens.push({ kind: "rbrace", value: ch }); i++; continue; }
    if (ch === ".") { tokens.push({ kind: "dot", value: ch }); i++; continue; }
    if (ch === ",") { tokens.push({ kind: "comma", value: ch }); i++; continue; }
    if (ch === ":") { tokens.push({ kind: "colon", value: ch }); i++; continue; }
    if (ch === "?") { tokens.push({ kind: "question", value: ch }); i++; continue; }
    throw new CelEvalError(`Unexpected character '${ch}' in CEL expression`);
  }
  tokens.push({ kind: "eof", value: "" });
  return tokens;
}

type CelAst =
  | { readonly kind: "literal"; readonly value: boolean | number | string | null }
  | { readonly kind: "ident"; readonly name: string }
  | { readonly kind: "list"; readonly items: readonly CelAst[] }
  | { readonly kind: "map"; readonly entries: readonly { key: CelAst; value: CelAst }[] }
  | { readonly kind: "unary"; readonly op: "!" | "-"; readonly expr: CelAst }
  | { readonly kind: "binary"; readonly op: string; readonly lhs: CelAst; readonly rhs: CelAst }
  | { readonly kind: "ternary"; readonly cond: CelAst; readonly whenTrue: CelAst; readonly whenFalse: CelAst }
  | { readonly kind: "call"; readonly fn: string; readonly args: readonly CelAst[] }
  | { readonly kind: "member"; readonly target: CelAst; readonly field: string }
  | { readonly kind: "method"; readonly target: CelAst; readonly method: string; readonly args: readonly CelAst[] }
  | { readonly kind: "index"; readonly target: CelAst; readonly index: CelAst };

const MAX_CEL_AST_DEPTH = 64;
const MAX_CEL_EVAL_STEPS = 10_000;

class CelParser {
  private pos = 0;
  private depth = 0;
  constructor(private readonly tokens: readonly CelToken[]) {}

  private enterDepth(): void {
    this.depth++;
    if (this.depth > MAX_CEL_AST_DEPTH) {
      throw new CelEvalError(`CEL expression exceeds maximum nesting depth (${MAX_CEL_AST_DEPTH})`);
    }
  }

  private leaveDepth(): void {
    this.depth--;
  }

  private peek(): CelToken {
    return this.tokens[this.pos] ?? { kind: "eof", value: "" };
  }

  private consume(): CelToken {
    const tok = this.peek();
    this.pos++;
    return tok;
  }

  private expect(kind: CelTokenKind): CelToken {
    const tok = this.consume();
    if (tok.kind !== kind) {
      throw new CelEvalError(`Expected ${kind} but got '${tok.value || tok.kind}'`);
    }
    return tok;
  }

  parse(): CelAst {
    const ast = this.parseTernary();
    if (this.peek().kind !== "eof") {
      throw new CelEvalError(`Unexpected token '${this.peek().value}'`);
    }
    return ast;
  }

  private parseTernary(): CelAst {
    this.enterDepth();
    try {
      const cond = this.parseOr();
      if (this.peek().kind === "question") {
        this.consume();
        const whenTrue = this.parseTernary();
        this.expect("colon");
        const whenFalse = this.parseTernary();
        return { kind: "ternary", cond, whenTrue, whenFalse };
      }
      return cond;
    } finally {
      this.leaveDepth();
    }
  }

  private parseOr(): CelAst {
    let left = this.parseAnd();
    let chain = 0;
    while (this.peek().kind === "op" && this.peek().value === "||") {
      if (++chain + this.depth > MAX_CEL_AST_DEPTH) {
        throw new CelEvalError(`CEL expression exceeds maximum nesting depth (${MAX_CEL_AST_DEPTH})`);
      }
      this.consume();
      const right = this.parseAnd();
      left = { kind: "binary", op: "||", lhs: left, rhs: right };
    }
    return left;
  }

  private parseAnd(): CelAst {
    let left = this.parseRel();
    let chain = 0;
    while (this.peek().kind === "op" && this.peek().value === "&&") {
      if (++chain + this.depth > MAX_CEL_AST_DEPTH) {
        throw new CelEvalError(`CEL expression exceeds maximum nesting depth (${MAX_CEL_AST_DEPTH})`);
      }
      this.consume();
      const right = this.parseRel();
      left = { kind: "binary", op: "&&", lhs: left, rhs: right };
    }
    return left;
  }

  private parseRel(): CelAst {
    let left = this.parseAdd();
    let chain = 0;
    while (true) {
      const tok = this.peek();
      if (
        (tok.kind === "op" &&
          (tok.value === "==" ||
            tok.value === "!=" ||
            tok.value === "<" ||
            tok.value === "<=" ||
            tok.value === ">" ||
            tok.value === ">=")) ||
        (tok.kind === "ident" && tok.value === "in")
      ) {
        if (++chain + this.depth > MAX_CEL_AST_DEPTH) {
          throw new CelEvalError(`CEL expression exceeds maximum nesting depth (${MAX_CEL_AST_DEPTH})`);
        }
        this.consume();
        const right = this.parseAdd();
        left = { kind: "binary", op: tok.value, lhs: left, rhs: right };
      } else {
        break;
      }
    }
    return left;
  }

  private parseAdd(): CelAst {
    let left = this.parseMul();
    let chain = 0;
    while (this.peek().kind === "op" && (this.peek().value === "+" || this.peek().value === "-")) {
      if (++chain + this.depth > MAX_CEL_AST_DEPTH) {
        throw new CelEvalError(`CEL expression exceeds maximum nesting depth (${MAX_CEL_AST_DEPTH})`);
      }
      const op = this.consume().value;
      const right = this.parseMul();
      left = { kind: "binary", op, lhs: left, rhs: right };
    }
    return left;
  }

  private parseMul(): CelAst {
    let left = this.parseUnary();
    let chain = 0;
    while (
      this.peek().kind === "op" &&
      (this.peek().value === "*" || this.peek().value === "/" || this.peek().value === "%")
    ) {
      if (++chain + this.depth > MAX_CEL_AST_DEPTH) {
        throw new CelEvalError(`CEL expression exceeds maximum nesting depth (${MAX_CEL_AST_DEPTH})`);
      }
      const op = this.consume().value;
      const right = this.parseUnary();
      left = { kind: "binary", op, lhs: left, rhs: right };
    }
    return left;
  }

  private parseUnary(): CelAst {
    if (this.peek().kind === "op" && (this.peek().value === "!" || this.peek().value === "-")) {
      this.enterDepth();
      try {
        const op = this.consume().value as "!" | "-";
        return { kind: "unary", op, expr: this.parseUnary() };
      } finally {
        this.leaveDepth();
      }
    }
    return this.parsePostfix();
  }

  private parsePostfix(): CelAst {
    let node = this.parsePrimary();
    let chain = 0;
    while (true) {
      if (this.peek().kind === "dot") {
        if (++chain + this.depth > MAX_CEL_AST_DEPTH) {
          throw new CelEvalError(`CEL expression exceeds maximum nesting depth (${MAX_CEL_AST_DEPTH})`);
        }
        this.consume();
        const field = this.expect("ident").value;
        if (this.peek().kind === "lparen") {
          const args = this.parseArgList();
          node = { kind: "method", target: node, method: field, args };
        } else {
          node = { kind: "member", target: node, field };
        }
      } else if (this.peek().kind === "lbracket") {
        if (++chain + this.depth > MAX_CEL_AST_DEPTH) {
          throw new CelEvalError(`CEL expression exceeds maximum nesting depth (${MAX_CEL_AST_DEPTH})`);
        }
        this.consume();
        const index = this.parseTernary();
        this.expect("rbracket");
        node = { kind: "index", target: node, index };
      } else {
        break;
      }
    }
    return node;
  }

  private parseArgList(): CelAst[] {
    this.expect("lparen");
    const args: CelAst[] = [];
    if (this.peek().kind !== "rparen") {
      args.push(this.parseTernary());
      while (this.peek().kind === "comma") {
        this.consume();
        args.push(this.parseTernary());
      }
    }
    this.expect("rparen");
    return args;
  }

  private parsePrimary(): CelAst {
    const tok = this.peek();
    if (tok.kind === "lparen") {
      this.consume();
      const inner = this.parseTernary();
      this.expect("rparen");
      return inner;
    }
    if (tok.kind === "lbracket") {
      this.consume();
      const items: CelAst[] = [];
      if (this.peek().kind !== "rbracket") {
        items.push(this.parseTernary());
        while (this.peek().kind === "comma") {
          this.consume();
          if (this.peek().kind === "rbracket") break;
          items.push(this.parseTernary());
        }
      }
      this.expect("rbracket");
      return { kind: "list", items };
    }
    if (tok.kind === "lbrace") {
      this.consume();
      const entries: { key: CelAst; value: CelAst }[] = [];
      if (this.peek().kind !== "rbrace") {
        const key = this.parseTernary();
        this.expect("colon");
        const value = this.parseTernary();
        entries.push({ key, value });
        while (this.peek().kind === "comma") {
          this.consume();
          if (this.peek().kind === "rbrace") break;
          const k = this.parseTernary();
          this.expect("colon");
          const v = this.parseTernary();
          entries.push({ key: k, value: v });
        }
      }
      this.expect("rbrace");
      return { kind: "map", entries };
    }
    if (tok.kind === "string") {
      this.consume();
      return { kind: "literal", value: tok.value };
    }
    if (tok.kind === "number") {
      this.consume();
      const cleaned = tok.value.replace(/[uU]$/, "");
      const num = Number(cleaned);
      if (!Number.isFinite(num)) {
        throw new CelEvalError(`Invalid numeric literal '${tok.value}'`);
      }
      return { kind: "literal", value: num };
    }
    if (tok.kind === "ident") {
      this.consume();
      if (tok.value === "true") return { kind: "literal", value: true };
      if (tok.value === "false") return { kind: "literal", value: false };
      if (tok.value === "null") return { kind: "literal", value: null };
      if (this.peek().kind === "lparen") {
        const args = this.parseArgList();
        return { kind: "call", fn: tok.value, args };
      }
      return { kind: "ident", name: tok.value };
    }
    throw new CelEvalError(`Unexpected token '${tok.value || tok.kind}'`);
  }
}

const astCache = new Map<string, CelAst>();

function parseCelCached(expression: string): CelAst {
  let ast = astCache.get(expression);
  if (!ast) {
    ast = new CelParser(tokenizeCel(expression)).parse();
    if (astCache.size > 2000) astCache.clear();
    astCache.set(expression, ast);
  }
  return ast;
}

const BUILTIN_FUNCTIONS = new Set([
  "timestamp",
  "duration",
  "ipaddress",
  "int",
  "uint",
  "double",
  "string",
  "bool",
  "size",
  "has",
]);

function collectFreeIdentifiers(ast: CelAst, bound: ReadonlySet<string>, out: Set<string>): void {
  switch (ast.kind) {
    case "literal":
      return;
    case "ident":
      if (!bound.has(ast.name) && !BUILTIN_FUNCTIONS.has(ast.name)) {
        out.add(ast.name);
      }
      return;
    case "list":
      for (const item of ast.items) collectFreeIdentifiers(item, bound, out);
      return;
    case "map":
      for (const e of ast.entries) {
        collectFreeIdentifiers(e.key, bound, out);
        collectFreeIdentifiers(e.value, bound, out);
      }
      return;
    case "unary":
      collectFreeIdentifiers(ast.expr, bound, out);
      return;
    case "binary":
      collectFreeIdentifiers(ast.lhs, bound, out);
      collectFreeIdentifiers(ast.rhs, bound, out);
      return;
    case "ternary":
      collectFreeIdentifiers(ast.cond, bound, out);
      collectFreeIdentifiers(ast.whenTrue, bound, out);
      collectFreeIdentifiers(ast.whenFalse, bound, out);
      return;
    case "call":
      for (const a of ast.args) collectFreeIdentifiers(a, bound, out);
      return;
    case "member":
      collectFreeIdentifiers(ast.target, bound, out);
      return;
    case "index":
      collectFreeIdentifiers(ast.target, bound, out);
      collectFreeIdentifiers(ast.index, bound, out);
      return;
    case "method": {
      collectFreeIdentifiers(ast.target, bound, out);
      if (
        (ast.method === "exists" ||
          ast.method === "all" ||
          ast.method === "filter" ||
          ast.method === "exists_one" ||
          ast.method === "map") &&
        ast.args.length === 2 &&
        ast.args[0]!.kind === "ident"
      ) {
        const nextBound = new Set(bound);
        nextBound.add(ast.args[0]!.name);
        collectFreeIdentifiers(ast.args[1]!, nextBound, out);
      } else {
        for (const a of ast.args) collectFreeIdentifiers(a, bound, out);
      }
      return;
    }
  }
}

export function validateCelExpression(
  expression: string,
  declaredParameters?: Readonly<Record<string, ConditionParamType>>,
): void {
  const ast = parseCelCached(expression);
  if (declaredParameters) {
    const free = new Set<string>();
    collectFreeIdentifiers(ast, new Set(), free);
    for (const ident of free) {
      if (!(ident in declaredParameters)) {
        throw new CelEvalError(
          `Undeclared parameter '${ident}' referenced in CEL expression '${expression}'`,
        );
      }
    }
  }
}

/* -------------------------------------------------------------------------- */
/*  Parameter coercion & validation                                           */
/* -------------------------------------------------------------------------- */

function coerceParamValue(name: string, raw: unknown, paramType: ConditionParamType): CelValue {
  const t = paramType.typeName.toLowerCase();
  switch (t) {
    case "any":
      return raw as CelValue;
    case "bool":
      if (typeof raw !== "boolean") {
        throw new CelEvalError(`Parameter '${name}' expects bool, got ${typeof raw}`);
      }
      return raw;
    case "string":
      if (typeof raw !== "string") {
        throw new CelEvalError(`Parameter '${name}' expects string, got ${typeof raw}`);
      }
      return raw;
    case "int": {
      if (typeof raw === "number" && Number.isInteger(raw) && Number.isSafeInteger(raw)) {
        return raw;
      }
      if (typeof raw === "string" && /^-?\d+$/.test(raw)) {
        const n = Number(raw);
        if (Number.isSafeInteger(n)) return n;
      }
      throw new CelEvalError(`Parameter '${name}' expects int, got ${JSON.stringify(raw)}`);
    }
    case "uint": {
      if (typeof raw === "number" && Number.isInteger(raw) && raw >= 0 && Number.isSafeInteger(raw)) {
        return raw;
      }
      if (typeof raw === "string" && /^\d+$/.test(raw)) {
        const n = Number(raw);
        if (Number.isSafeInteger(n)) return n;
      }
      throw new CelEvalError(`Parameter '${name}' expects uint, got ${JSON.stringify(raw)}`);
    }
    case "double": {
      if (typeof raw === "number") {
        if (!Number.isFinite(raw)) {
          throw new CelEvalError(`Parameter '${name}' must be a finite double`);
        }
        return raw;
      }
      throw new CelEvalError(`Parameter '${name}' expects double, got ${typeof raw}`);
    }
    case "timestamp":
      if (isCelTimestamp(raw)) return raw;
      if (raw instanceof Date && Number.isFinite(raw.getTime())) {
        return makeCelTimestamp(raw.getTime());
      }
      if (typeof raw === "string") return parseTimestamp(raw);
      throw new CelEvalError(`Parameter '${name}' expects timestamp`);
    case "duration":
      if (isCelDuration(raw)) return raw;
      if (typeof raw === "string") return parseDuration(raw);
      throw new CelEvalError(`Parameter '${name}' expects duration`);
    case "ipaddress":
      if (isCelIpAddress(raw)) return raw;
      if (typeof raw === "string") return parseIpAddress(raw);
      throw new CelEvalError(`Parameter '${name}' expects ipaddress`);
    case "list": {
      if (!Array.isArray(raw)) {
        throw new CelEvalError(`Parameter '${name}' expects list`);
      }
      const elemType = paramType.genericTypes?.[0];
      if (!elemType) return raw as CelValue[];
      if (elemType.typeName === "string") {
        for (let i = 0; i < raw.length; i++) {
          if (typeof raw[i] !== "string") {
            throw new CelEvalError(`Parameter '${name}[${i}]' expects string`);
          }
        }
        return raw as CelValue[];
      }
      if (elemType.typeName === "bool") {
        for (let i = 0; i < raw.length; i++) {
          if (typeof raw[i] !== "boolean") {
            throw new CelEvalError(`Parameter '${name}[${i}]' expects bool`);
          }
        }
        return raw as CelValue[];
      }
      return raw.map((el, idx) => coerceParamValue(`${name}[${idx}]`, el, elemType));
    }
    case "map": {
      if (!isCelMap(raw)) {
        throw new CelEvalError(`Parameter '${name}' expects map`);
      }
      const valType = paramType.genericTypes?.[0];
      const obj = raw as Record<string, unknown>;
      const coerced = Object.create(null) as Record<string, CelValue>;
      for (const [k, v] of Object.entries(obj)) {
        coerced[k] = valType ? coerceParamValue(`${name}.${k}`, v, valType) : (v as CelValue);
      }
      return coerced;
    }
    default:
      throw new CelEvalError(`Unsupported condition parameter type '${paramType.typeName}'`);
  }
}

/* -------------------------------------------------------------------------- */
/*  AST Evaluator                                                             */
/* -------------------------------------------------------------------------- */

function celEqual(a: CelValue, b: CelValue): boolean {
  if (typeof a !== "object" || a === null || typeof b !== "object" || b === null) {
    return a === b;
  }
  if (isCelTimestamp(a) && isCelTimestamp(b)) return a.ms === b.ms;
  if (isCelDuration(a) && isCelDuration(b)) return a.ms === b.ms;
  if (isCelIpAddress(a) && isCelIpAddress(b)) {
    return a.version === b.version && (a.version === 4 ? a.v4 === b.v4 : a.bits === b.bits);
  }
  if (Array.isArray(a) && Array.isArray(b)) {
    if (a.length !== b.length) return false;
    for (let i = 0; i < a.length; i++) {
      if (!celEqual(a[i]!, b[i]!)) return false;
    }
    return true;
  }
  return a === b;
}

function celCompare(a: CelValue, b: CelValue): number {
  if (typeof a === "number" && typeof b === "number") return a < b ? -1 : a > b ? 1 : 0;
  if (typeof a === "string" && typeof b === "string") return a < b ? -1 : a > b ? 1 : 0;
  if (isCelTimestamp(a) && isCelTimestamp(b)) return a.ms < b.ms ? -1 : a.ms > b.ms ? 1 : 0;
  if (isCelDuration(a) && isCelDuration(b)) return a.ms < b.ms ? -1 : a.ms > b.ms ? 1 : 0;
  throw new CelEvalError("Incompatible types for relational comparison");
}

interface EvalBudget {
  steps: number;
}

function evalCelAst(
  ast: CelAst,
  env: Record<string, CelValue>,
  budget: EvalBudget = { steps: 0 },
  depth = 0,
): CelValue {
  if (depth > MAX_CEL_AST_DEPTH) {
    throw new CelEvalError(`CEL evaluation exceeded maximum depth (${MAX_CEL_AST_DEPTH})`);
  }
  budget.steps++;
  if (budget.steps > MAX_CEL_EVAL_STEPS) {
    throw new CelEvalError(`CEL evaluation exceeded step budget (${MAX_CEL_EVAL_STEPS})`);
  }
  const nextDepth = depth + 1;
  switch (ast.kind) {
    case "literal":
      return ast.value;
    case "ident": {
      if (!Object.hasOwn(env, ast.name)) {
        throw new CelEvalError(`Missing condition parameter '${ast.name}'`);
      }
      return env[ast.name]!;
    }
    case "list":
      return ast.items.map((item) => evalCelAst(item, env, budget, nextDepth));
    case "map": {
      const out = Object.create(null) as Record<string, CelValue>;
      for (const e of ast.entries) {
        const k = evalCelAst(e.key, env, budget, nextDepth);
        out[String(k)] = evalCelAst(e.value, env, budget, nextDepth);
      }
      return out;
    }
    case "unary": {
      const v = evalCelAst(ast.expr, env, budget, nextDepth);
      if (ast.op === "!") {
        if (typeof v !== "boolean") throw new CelEvalError("Operator '!' expects bool");
        return !v;
      }
      if (typeof v !== "number") throw new CelEvalError("Unary '-' expects number");
      return -v;
    }
    case "ternary": {
      const cond = evalCelAst(ast.cond, env, budget, nextDepth);
      if (typeof cond !== "boolean") throw new CelEvalError("Ternary condition must be bool");
      return cond
        ? evalCelAst(ast.whenTrue, env, budget, nextDepth)
        : evalCelAst(ast.whenFalse, env, budget, nextDepth);
    }
    case "binary": {
      if (ast.op === "||") {
        const l = evalCelAst(ast.lhs, env, budget, nextDepth);
        if (typeof l !== "boolean") throw new CelEvalError("Operator '||' expects bool");
        if (l) return true;
        const r = evalCelAst(ast.rhs, env, budget, nextDepth);
        if (typeof r !== "boolean") throw new CelEvalError("Operator '||' expects bool");
        return r;
      }
      if (ast.op === "&&") {
        const l = evalCelAst(ast.lhs, env, budget, nextDepth);
        if (typeof l !== "boolean") throw new CelEvalError("Operator '&&' expects bool");
        if (!l) return false;
        const r = evalCelAst(ast.rhs, env, budget, nextDepth);
        if (typeof r !== "boolean") throw new CelEvalError("Operator '&&' expects bool");
        return r;
      }
      const l = evalCelAst(ast.lhs, env, budget, nextDepth);
      const r = evalCelAst(ast.rhs, env, budget, nextDepth);
      switch (ast.op) {
        case "==": return celEqual(l, r);
        case "!=": return !celEqual(l, r);
        case "<": return celCompare(l, r) < 0;
        case "<=": return celCompare(l, r) <= 0;
        case ">": return celCompare(l, r) > 0;
        case ">=": return celCompare(l, r) >= 0;
        case "in": {
          if (Array.isArray(r)) return r.some((el) => celEqual(l, el));
          if (isCelMap(r)) {
            return Object.hasOwn(r, String(l));
          }
          throw new CelEvalError("Operator 'in' expects list or map on RHS");
        }
        case "+": {
          if (typeof l === "number" && typeof r === "number") return l + r;
          if (typeof l === "string" && typeof r === "string") return l + r;
          if (Array.isArray(l) && Array.isArray(r)) return [...l, ...r];
          if (isCelTimestamp(l) && isCelDuration(r)) return makeCelTimestamp(l.ms + r.ms);
          if (isCelDuration(l) && isCelTimestamp(r)) return makeCelTimestamp(l.ms + r.ms);
          if (isCelDuration(l) && isCelDuration(r)) return makeCelDuration(l.ms + r.ms);
          throw new CelEvalError("Incompatible types for '+'");
        }
        case "-": {
          if (typeof l === "number" && typeof r === "number") return l - r;
          if (isCelTimestamp(l) && isCelDuration(r)) return makeCelTimestamp(l.ms - r.ms);
          if (isCelTimestamp(l) && isCelTimestamp(r)) return makeCelDuration(l.ms - r.ms);
          if (isCelDuration(l) && isCelDuration(r)) return makeCelDuration(l.ms - r.ms);
          throw new CelEvalError("Incompatible types for '-'");
        }
        case "*":
          if (typeof l === "number" && typeof r === "number") return l * r;
          throw new CelEvalError("Incompatible types for '*'");
        case "/":
          if (typeof l === "number" && typeof r === "number") {
            if (r === 0) throw new CelEvalError("Division by zero");
            return l / r;
          }
          throw new CelEvalError("Incompatible types for '/'");
        case "%":
          if (typeof l === "number" && typeof r === "number") {
            if (r === 0) throw new CelEvalError("Modulo by zero");
            return l % r;
          }
          throw new CelEvalError("Incompatible types for '%'");
        default:
          throw new CelEvalError(`Unknown binary operator '${ast.op}'`);
      }
    }
    case "call": {
      if (ast.fn === "has") {
        if (ast.args.length !== 1 || ast.args[0]!.kind !== "member") {
          throw new CelEvalError("has() macro expects a single member selection (e.g. has(m.field))");
        }
        const memberNode = ast.args[0]!;
        const target = evalCelAst(memberNode.target, env, budget, nextDepth);
        if (!isCelMap(target)) {
          return false;
        }
        return Object.hasOwn(target, memberNode.field);
      }
      const args = ast.args.map((a) => evalCelAst(a, env, budget, nextDepth));
      switch (ast.fn) {
        case "timestamp":
          if (args.length !== 1 || typeof args[0] !== "string") {
            throw new CelEvalError("timestamp() requires 1 string argument");
          }
          return parseTimestamp(args[0]);
        case "duration":
          if (args.length !== 1 || typeof args[0] !== "string") {
            throw new CelEvalError("duration() requires 1 string argument");
          }
          return parseDuration(args[0]);
        case "ipaddress":
          if (args.length !== 1 || typeof args[0] !== "string") {
            throw new CelEvalError("ipaddress() requires 1 string argument");
          }
          return parseIpAddress(args[0]);
        case "size": {
          if (args.length !== 1) throw new CelEvalError("size() requires 1 argument");
          const v = args[0]!;
          if (typeof v === "string" || Array.isArray(v)) return v.length;
          if (isCelMap(v)) return Object.keys(v).length;
          throw new CelEvalError("size() expects string, list, or map");
        }
        case "int":
        case "uint":
        case "double": {
          if (args.length !== 1) throw new CelEvalError(`${ast.fn}() requires 1 argument`);
          const n = Number(args[0]);
          if (!Number.isFinite(n)) throw new CelEvalError(`Cannot convert to ${ast.fn}`);
          if (ast.fn === "double") return n;
          const truncated = Math.trunc(n);
          if (!Number.isSafeInteger(truncated)) throw new CelEvalError(`Cannot convert to ${ast.fn}`);
          if (ast.fn === "uint" && truncated < 0) {
            throw new CelEvalError("Cannot convert negative number to uint");
          }
          return truncated;
        }
        case "string":
          if (args.length !== 1) throw new CelEvalError("string() requires 1 argument");
          return String(args[0]);
        case "bool":
          if (args.length !== 1) throw new CelEvalError("bool() requires 1 argument");
          if (typeof args[0] === "boolean") return args[0];
          if (args[0] === "true") return true;
          if (args[0] === "false") return false;
          throw new CelEvalError("Cannot convert to bool");
        default:
          throw new CelEvalError(`Unknown CEL function '${ast.fn}'`);
      }
    }
    case "member": {
      const target = evalCelAst(ast.target, env, budget, nextDepth);
      if (!isCelMap(target)) {
        throw new CelEvalError(`Cannot access field '${ast.field}' on non-map value`);
      }
      if (!Object.hasOwn(target, ast.field)) {
        throw new CelEvalError(`Field '${ast.field}' not found`);
      }
      return target[ast.field]!;
    }
    case "index": {
      const target = evalCelAst(ast.target, env, budget, nextDepth);
      const idx = evalCelAst(ast.index, env, budget, nextDepth);
      if (Array.isArray(target)) {
        if (typeof idx !== "number" || !Number.isInteger(idx) || idx < 0 || idx >= target.length) {
          throw new CelEvalError(`List index ${String(idx)} out of bounds`);
        }
        return target[idx]!;
      }
      if (isCelMap(target)) {
        const key = String(idx);
        if (!Object.hasOwn(target, key)) throw new CelEvalError(`Key '${key}' not found in map`);
        return target[key]!;
      }
      throw new CelEvalError("Cannot index non-list/non-map value");
    }
    case "method": {
      const target = evalCelAst(ast.target, env, budget, nextDepth);
      if (
        ast.method === "exists" ||
        ast.method === "all" ||
        ast.method === "filter" ||
        ast.method === "exists_one" ||
        ast.method === "map"
      ) {
        if (ast.args.length !== 2 || ast.args[0]!.kind !== "ident") {
          throw new CelEvalError(`Macro '${ast.method}' expects (ident, expr)`);
        }
        const varName = ast.args[0]!.name;
        const body = ast.args[1]!;
        const items: CelValue[] = Array.isArray(target)
          ? [...target]
          : isCelMap(target)
            ? Object.keys(target)
            : (() => {
                throw new CelEvalError(`Macro '${ast.method}' requires list or map`);
              })();

        const hadPrev = Object.hasOwn(env, varName);
        const prevVal = env[varName];
        try {
          if (ast.method === "map") {
            const out: CelValue[] = new Array(items.length);
            for (let i = 0; i < items.length; i++) {
              env[varName] = items[i]!;
              out[i] = evalCelAst(body, env, budget, nextDepth);
            }
            return out;
          }
          if (ast.method === "filter") {
            const out: CelValue[] = [];
            for (let i = 0; i < items.length; i++) {
              env[varName] = items[i]!;
              if (evalCelAst(body, env, budget, nextDepth)) out.push(items[i]!);
            }
            return out;
          }
          if (ast.method === "exists") {
            for (let i = 0; i < items.length; i++) {
              env[varName] = items[i]!;
              if (evalCelAst(body, env, budget, nextDepth)) return true;
            }
            return false;
          }
          if (ast.method === "all") {
            for (let i = 0; i < items.length; i++) {
              env[varName] = items[i]!;
              if (!evalCelAst(body, env, budget, nextDepth)) return false;
            }
            return true;
          }
          let matches = 0;
          for (let i = 0; i < items.length; i++) {
            env[varName] = items[i]!;
            if (evalCelAst(body, env, budget, nextDepth)) matches++;
          }
          return matches === 1;
        } finally {
          if (hadPrev) env[varName] = prevVal!;
          else delete env[varName];
        }
      }

      const argCount = ast.args.length;
      const arg0 = argCount === 1 ? evalCelAst(ast.args[0]!, env, budget, nextDepth) : undefined;
      switch (ast.method) {
        case "in_cidr": {
          if (!isCelIpAddress(target) || argCount !== 1 || typeof arg0 !== "string") {
            throw new CelEvalError("in_cidr() requires ipaddress target and string CIDR argument");
          }
          return ipInCidr(target, arg0);
        }
        case "getFullYear":
          if (!isCelTimestamp(target)) throw new CelEvalError("getFullYear() requires timestamp");
          return new Date(target.ms).getUTCFullYear();
        case "getMonth":
          if (!isCelTimestamp(target)) throw new CelEvalError("getMonth() requires timestamp");
          return new Date(target.ms).getUTCMonth();
        case "getDate":
          if (!isCelTimestamp(target)) throw new CelEvalError("getDate() requires timestamp");
          return new Date(target.ms).getUTCDate();
        case "getDayOfWeek":
          if (!isCelTimestamp(target)) throw new CelEvalError("getDayOfWeek() requires timestamp");
          return new Date(target.ms).getUTCDay();
        case "getHours":
          if (isCelTimestamp(target)) return new Date(target.ms).getUTCHours();
          if (isCelDuration(target)) return Math.trunc(target.ms / 3_600_000);
          throw new CelEvalError("getHours() requires timestamp or duration");
        case "getMinutes":
          if (isCelTimestamp(target)) return new Date(target.ms).getUTCMinutes();
          if (isCelDuration(target)) return Math.trunc(target.ms / 60_000);
          throw new CelEvalError("getMinutes() requires timestamp or duration");
        case "getSeconds":
          if (isCelTimestamp(target)) return new Date(target.ms).getUTCSeconds();
          if (isCelDuration(target)) return Math.trunc(target.ms / 1_000);
          throw new CelEvalError("getSeconds() requires timestamp or duration");
        case "getMilliseconds":
          if (isCelTimestamp(target)) return new Date(target.ms).getUTCMilliseconds();
          if (isCelDuration(target)) return target.ms;
          throw new CelEvalError("getMilliseconds() requires timestamp or duration");
        case "contains":
          if (typeof target !== "string" || argCount !== 1 || typeof arg0 !== "string") {
            throw new CelEvalError("contains() requires string target and string argument");
          }
          return target.includes(arg0);
        case "startsWith":
          if (typeof target !== "string" || argCount !== 1 || typeof arg0 !== "string") {
            throw new CelEvalError("startsWith() requires string target and string argument");
          }
          return target.startsWith(arg0);
        case "endsWith":
          if (typeof target !== "string" || argCount !== 1 || typeof arg0 !== "string") {
            throw new CelEvalError("endsWith() requires string target and string argument");
          }
          return target.endsWith(arg0);
        case "matches":
          if (typeof target !== "string" || argCount !== 1 || typeof arg0 !== "string") {
            throw new CelEvalError("matches() requires string target and regex string argument");
          }
          if (target.length > MAX_REGEX_SUBJECT_LENGTH) {
            throw new CelEvalError(
              `Regex subject exceeds maximum length (${MAX_REGEX_SUBJECT_LENGTH})`,
            );
          }
          return getCachedRegExp(arg0).test(target);
        case "size":
          if (typeof target === "string" || Array.isArray(target)) return target.length;
          if (isCelMap(target)) return Object.keys(target).length;
          throw new CelEvalError("size() expects string, list, or map");
        default:
          throw new CelEvalError(`Unknown CEL method '${ast.method}'`);
      }
    }
  }
}

/* -------------------------------------------------------------------------- */
/*  OpenFGA 1.1 Condition evaluation (named conditions + inline $expression)  */
/* -------------------------------------------------------------------------- */

function parseParamTypeString(raw: string): ConditionParamType {
  const trimmed = raw.trim();
  const lt = trimmed.indexOf("<");
  if (lt === -1) return { typeName: trimmed };
  const gt = trimmed.lastIndexOf(">");
  if (gt <= lt) throw new CelEvalError(`Malformed parameter type '${raw}'`);
  const base = trimmed.slice(0, lt).trim();
  const inner = trimmed.slice(lt + 1, gt).trim();
  return { typeName: base, genericTypes: [parseParamTypeString(inner)] };
}

interface CompiledCondition {
  readonly paramNames: readonly string[];
  readonly paramTypes: readonly ConditionParamType[];
  readonly ast: CelAst;
}

const compiledConditionCache = new WeakMap<ConditionDef, CompiledCondition>();

function getCompiledCondition(condDef: ConditionDef): CompiledCondition {
  let compiled = compiledConditionCache.get(condDef);
  if (!compiled) {
    const entries = Object.entries(condDef.parameters);
    const paramNames: string[] = new Array(entries.length);
    const paramTypes: ConditionParamType[] = new Array(entries.length);
    for (let i = 0; i < entries.length; i++) {
      paramNames[i] = entries[i]![0];
      paramTypes[i] = entries[i]![1];
    }
    compiled = {
      paramNames,
      paramTypes,
      ast: parseCelCached(condDef.expression),
    };
    compiledConditionCache.set(condDef, compiled);
  }
  return compiled;
}

const sharedBudget: EvalBudget = { steps: 0 };

function evalCompiledConditionDirect(
  condDef: ConditionDef,
  primaryContext: Readonly<Record<string, unknown>> | undefined,
  fallbackContext: Readonly<Record<string, unknown>> | undefined,
  onError: (msg: string) => void,
): CondOutcome {
  try {
    const compiled = getCompiledCondition(condDef);
    const env = Object.create(null) as Record<string, CelValue>;
    const names = compiled.paramNames;
    const types = compiled.paramTypes;
    for (let i = 0; i < names.length; i++) {
      const paramName = names[i]!;
      let raw: unknown;
      if (primaryContext !== undefined && Object.hasOwn(primaryContext, paramName)) {
        raw = primaryContext[paramName];
      } else if (fallbackContext !== undefined && Object.hasOwn(fallbackContext, paramName)) {
        raw = fallbackContext[paramName];
      } else {
        onError(`Missing required parameter '${paramName}' for condition '${condDef.name}'`);
        return "error";
      }
      if (raw === undefined) {
        onError(`Missing required parameter '${paramName}' for condition '${condDef.name}'`);
        return "error";
      }
      env[paramName] = coerceParamValue(paramName, raw, types[i]!);
    }
    sharedBudget.steps = 0;
    const result = evalCelAst(compiled.ast, env, sharedBudget, 0);
    if (typeof result !== "boolean") {
      onError(`Condition '${condDef.name}' evaluated to non-boolean value`);
      return "error";
    }
    return result ? "satisfied" : "unsatisfied";
  } catch (err) {
    onError(err instanceof Error ? err.message : String(err));
    return "error";
  }
}

export function evaluateConditionExpression(
  condDef: ConditionDef,
  primaryContext: Readonly<Record<string, unknown>> | undefined,
  fallbackContext?: Readonly<Record<string, unknown>>,
): { readonly outcome: "satisfied" | "unsatisfied" } | { readonly outcome: "error"; readonly message: string } {
  let errMsg = "";
  const outcome = evalCompiledConditionDirect(condDef, primaryContext, fallbackContext, (msg) => {
    errMsg = msg;
  });
  return outcome === "error" ? { outcome: "error", message: errMsg } : { outcome };
}

function evaluateInlineExpression(
  tupleContext: Readonly<Record<string, unknown>> | undefined,
  requestContext: Readonly<Record<string, unknown>> | undefined,
): { readonly outcome: "satisfied" | "unsatisfied" } | { readonly outcome: "error"; readonly message: string } {
  const expr = tupleContext?.expression;
  if (typeof expr !== "string" || expr.trim().length === 0) {
    return { outcome: "error", message: "Inline $expression tuple is missing string 'expression' context" };
  }

  let ast: CelAst;
  try {
    ast = parseCelCached(expr);
  } catch (err) {
    return { outcome: "error", message: err instanceof Error ? err.message : String(err) };
  }

  const rawParams = tupleContext?.parameters;
  const parameters: Record<string, ConditionParamType> = {};
  if (typeof rawParams === "object" && rawParams !== null && !Array.isArray(rawParams)) {
    for (const [k, v] of Object.entries(rawParams as Record<string, unknown>)) {
      if (typeof v !== "string") {
        return { outcome: "error", message: `Inline $expression parameter '${k}' type must be string` };
      }
      parameters[k] = parseParamTypeString(v);
    }
  } else {
    // Infer undeclared free identifiers as string parameters per OpenFGA 1.1 `$expression` spec
    const free = new Set<string>();
    collectFreeIdentifiers(ast, new Set(), free);
    for (const ident of free) {
      parameters[ident] = { typeName: "string" };
    }
  }

  // Merge tuple-level constant context (excluding reserved `expression` and `parameters`) under request context
  const merged = Object.create(null) as Record<string, unknown>;
  if (tupleContext) {
    for (const [k, v] of Object.entries(tupleContext)) {
      if (k !== "expression" && k !== "parameters") merged[k] = v;
    }
  }
  if (requestContext) {
    for (const [k, v] of Object.entries(requestContext)) {
      merged[k] = v;
    }
  }

  return evaluateConditionExpression(
    { name: "$expression", parameters, expression: expr },
    merged,
  );
}

export const alwaysSatisfiedCondEval: CondEval = () => "satisfied";

export function createConditionEvaluator(
  model: AuthModel,
  requestContext?: Readonly<Record<string, unknown>>,
): { readonly evalCond: CondEval; readonly getLastError: () => string | undefined } {
  let lastError: string | undefined;

  const evalCond: CondEval = (tuple: Tuple): CondOutcome => {
    const cond = tuple.condition;
    if (!cond) return "satisfied";

    if (cond.name === "$expression") {
      const res = evaluateInlineExpression(cond.context, requestContext);
      if (res.outcome === "error") {
        lastError ??= res.message;
        return "error";
      }
      return res.outcome;
    }

    const condDef = model.conditions?.[cond.name];
    if (!condDef) {
      lastError ??= `Condition '${cond.name}' is not defined in authorization model`;
      return "error";
    }

    return evalCompiledConditionDirect(condDef, requestContext, cond.context, (msg) => {
      lastError ??= msg;
    });
  };

  return {
    evalCond,
    getLastError: () => lastError,
  };
}
