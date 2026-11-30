import type { AuthModel, CondEval, ConditionDef, ConditionParamType, CondOutcome, Tuple } from "./types.ts";

/* -------------------------------------------------------------------------- */
/*  Tagged CEL runtime values                                                 */
/* -------------------------------------------------------------------------- */

const CEL_TAG = Symbol("warded.cel.tag");

interface CelTimestamp {
  readonly [CEL_TAG]: "timestamp";
  readonly ms: number;
  readonly ns: bigint;
}

interface CelDuration {
  readonly [CEL_TAG]: "duration";
  readonly ms: number;
  readonly ns: bigint;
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

const MAX_TIMESTAMP_MS = 8.64e15;
const NS_PER_MS = 1_000_000n;
const NS_PER_SEC = 1_000_000_000n;
const MAX_TIMESTAMP_NS = 8_640_000_000_000_000_000_000n;
const MAX_DURATION_NS = 315_576_000_000_000_000_000n;
const MAX_TIMESTAMP_STRING_LENGTH = 64;
const MAX_IP_STRING_LENGTH = 45;
const MAX_CIDR_STRING_LENGTH = 49;

function floorDivBigInt(a: bigint, b: bigint): bigint {
  const q = a / b;
  const r = a % b;
  return r < 0n ? q - 1n : q;
}

const makeCelTimestampFromNs = (ns: bigint): CelTimestamp => {
  if (ns > MAX_TIMESTAMP_NS || ns < -MAX_TIMESTAMP_NS) {
    throw new CelEvalError("Timestamp value out of representable range");
  }
  const ms = Number(floorDivBigInt(ns, NS_PER_MS));
  return { [CEL_TAG]: "timestamp", ms: ms === 0 ? 0 : ms, ns };
};

const makeCelTimestampFromMs = (ms: number): CelTimestamp => {
  if (!Number.isFinite(ms) || Math.abs(ms) > MAX_TIMESTAMP_MS) {
    throw new CelEvalError("Timestamp value out of representable range");
  }
  return makeCelTimestampFromNs(BigInt(Math.trunc(ms)) * NS_PER_MS);
};

const makeCelDurationFromNs = (ns: bigint): CelDuration => {
  if (ns > MAX_DURATION_NS || ns < -MAX_DURATION_NS) {
    throw new CelEvalError("Duration value out of representable range");
  }
  const ms = Number(ns) / 1_000_000;
  return { [CEL_TAG]: "duration", ms: ms === 0 ? 0 : ms, ns };
};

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
  if (raw.length < 2 || raw.length > MAX_IP_STRING_LENGTH) return undefined;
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
const MAX_REGEX_STATES = 1024;
const MAX_CEL_REGEX_WORK = 250_000;

type NfaState =
  | { readonly kind: "match" }
  | { readonly kind: "eps"; out: number }
  | { readonly kind: "split"; out1: number; out2: number }
  | { readonly kind: "startAnchor"; out: number }
  | { readonly kind: "endAnchor"; out: number }
  | { readonly kind: "wordBoundary"; readonly negated: boolean; out: number }
  | { readonly kind: "char"; readonly pred: (code: number) => boolean; out: number };

interface NfaFragment {
  readonly start: number;
  readonly end: number;
}

interface CompiledLinearRegex {
  readonly states: readonly NfaState[];
  readonly start: number;
  readonly matchState: number;
}

const isDigitCode = (c: number): boolean => c >= 48 && c <= 57;
const isWordCode = (c: number): boolean =>
  (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95;
const isSpaceCode = (c: number): boolean =>
  c === 32 || c === 9 || c === 10 || c === 13 || c === 11 || c === 12;

const shorthandClassPred = (ch: string): ((c: number) => boolean) | undefined => {
  switch (ch) {
    case "d":
      return isDigitCode;
    case "D":
      return (c) => !isDigitCode(c);
    case "w":
      return isWordCode;
    case "W":
      return (c) => !isWordCode(c);
    case "s":
      return isSpaceCode;
    case "S":
      return (c) => !isSpaceCode(c);
    default:
      return undefined;
  }
};

const isAsciiAlnum = (ch: string): boolean => {
  const c = ch.charCodeAt(0);
  return (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
};

const isHexDigit = (ch: string): boolean => {
  const c = ch.charCodeAt(0);
  return (c >= 48 && c <= 57) || (c >= 65 && c <= 70) || (c >= 97 && c <= 102);
};

type RegexAst =
  | { readonly kind: "empty" }
  | { readonly kind: "startAnchor" }
  | { readonly kind: "endAnchor" }
  | { readonly kind: "wordBoundary"; readonly negated: boolean }
  | { readonly kind: "char"; readonly pred: (code: number) => boolean }
  | { readonly kind: "concat"; readonly parts: readonly RegexAst[] }
  | { readonly kind: "alt"; readonly branches: readonly RegexAst[] }
  | { readonly kind: "repeat"; readonly atom: RegexAst; readonly min: number; readonly max: number | undefined };

class LinearRegexParser {
  private pos = 0;
  private depth = 0;

  constructor(private readonly pattern: string) {}

  parse(): RegexAst {
    const ast = this.parseAlt();
    if (this.pos < this.pattern.length) {
      throw new CelEvalError(`Unexpected '${this.pattern[this.pos]}' in regex pattern`);
    }
    return ast;
  }

  private parseAlt(): RegexAst {
    const branches: RegexAst[] = [this.parseConcat()];
    while (this.pos < this.pattern.length && this.pattern[this.pos] === "|") {
      this.pos++;
      branches.push(this.parseConcat());
    }
    return branches.length === 1 ? branches[0]! : { kind: "alt", branches };
  }

  private parseConcat(): RegexAst {
    const parts: RegexAst[] = [];
    while (this.pos < this.pattern.length) {
      const ch = this.pattern[this.pos]!;
      if (ch === ")" || ch === "|") break;
      parts.push(this.parseQuantified());
    }
    if (parts.length === 0) return { kind: "empty" };
    return parts.length === 1 ? parts[0]! : { kind: "concat", parts };
  }

  private isBraceQuantifierStart(): boolean {
    if (this.pattern[this.pos] !== "{") return false;
    const close = this.pattern.indexOf("}", this.pos + 1);
    if (close === -1) return false;
    return /^(\d+)(?:,(\d*))?$/.test(this.pattern.slice(this.pos + 1, close));
  }

  private tryReadQuantifier(): { readonly min: number; readonly max: number | undefined } | undefined {
    if (this.pos >= this.pattern.length) return undefined;
    const ch = this.pattern[this.pos]!;
    if (ch === "*" || ch === "+" || ch === "?") {
      this.pos++;
      if (this.pattern[this.pos] === "?") this.pos++;
      return { min: ch === "+" ? 1 : 0, max: ch === "?" ? 1 : undefined };
    }
    if (ch === "{") {
      const close = this.pattern.indexOf("}", this.pos + 1);
      if (close === -1) return undefined;
      const body = this.pattern.slice(this.pos + 1, close);
      const m = /^(\d+)(?:,(\d*))?$/.exec(body);
      if (!m) return undefined;
      const min = Number(m[1]);
      const max = m[2] === undefined ? min : m[2] === "" ? undefined : Number(m[2]);
      if (max !== undefined && max < min) {
        throw new CelEvalError(`Invalid regex quantifier '{${body}}'`);
      }
      if (min > MAX_REGEX_STATES || (max !== undefined && max > MAX_REGEX_STATES)) {
        throw new CelEvalError(`Regex quantifier '{${body}}' exceeds state budget`);
      }
      this.pos = close + 1;
      if (this.pattern[this.pos] === "?") this.pos++;
      return { min, max };
    }
    return undefined;
  }

  private parseQuantified(): RegexAst {
    const atom = this.parseAtom();
    const quant = this.tryReadQuantifier();
    if (!quant) return atom;
    const next = this.pattern[this.pos];
    if (next === "*" || next === "+" || next === "?" || this.isBraceQuantifierStart()) {
      throw new CelEvalError(
        `Stacked or possessive regex quantifier '${next}' is not supported in CEL matches()`,
      );
    }
    return { kind: "repeat", atom, min: quant.min, max: quant.max };
  }

  private parseAtom(): RegexAst {
    const ch = this.pattern[this.pos]!;
    if (ch === "*" || ch === "+" || ch === "?" || (ch === "{" && this.isBraceQuantifierStart())) {
      throw new CelEvalError(`Nothing to repeat before '${ch}' in regex pattern`);
    }
    if (ch === "^") {
      this.pos++;
      return { kind: "startAnchor" };
    }
    if (ch === "$") {
      this.pos++;
      return { kind: "endAnchor" };
    }
    if (ch === ".") {
      this.pos++;
      return { kind: "char", pred: (c) => c !== 10 && c !== 13 };
    }
    if (ch === "\\") {
      this.pos++;
      return this.parseAtomEscape();
    }
    if (ch === "[") {
      return this.parseCharClass();
    }
    if (ch === "(") {
      this.pos++;
      this.depth++;
      if (this.depth > MAX_CEL_AST_DEPTH) {
        throw new CelEvalError("Regex group nesting exceeds maximum depth");
      }
      if (this.pattern[this.pos] === "?") {
        if (this.pattern[this.pos + 1] === ":") {
          this.pos += 2;
        } else {
          throw new CelEvalError("Unsupported regex group syntax (lookarounds/flags) in CEL matches()");
        }
      }
      const inner = this.parseAlt();
      if (this.pattern[this.pos] !== ")") {
        throw new CelEvalError("Invalid regex pattern: unterminated '('");
      }
      this.pos++;
      this.depth--;
      return inner;
    }
    this.pos++;
    const code = ch.charCodeAt(0);
    return { kind: "char", pred: (c) => c === code };
  }

  private parseCharClass(): RegexAst {
    this.pos++;
    let negated = false;
    if (this.pattern[this.pos] === "^") {
      negated = true;
      this.pos++;
    }
    const preds: ((c: number) => boolean)[] = [];
    let first = true;
    while (this.pos < this.pattern.length) {
      const ch = this.pattern[this.pos]!;
      if (ch === "]" && !first) {
        this.pos++;
        return {
          kind: "char",
          pred: (c) => {
            for (let i = 0; i < preds.length; i++) {
              if (preds[i]!(c)) return !negated;
            }
            return negated;
          },
        };
      }
      if (
        ch === "[" &&
        (this.pattern[this.pos + 1] === ":" ||
          this.pattern[this.pos + 1] === "=" ||
          this.pattern[this.pos + 1] === ".")
      ) {
        throw new CelEvalError(
          `Unsupported POSIX bracket expression '[${this.pattern[this.pos + 1]}...]' in CEL matches()`,
        );
      }
      first = false;
      const item = this.readClassAtom();
      if (
        item.singleCode !== undefined &&
        this.pattern[this.pos] === "-" &&
        this.pos + 1 < this.pattern.length &&
        this.pattern[this.pos + 1] !== "]"
      ) {
        this.pos++;
        const end = this.readClassAtom();
        if (end.singleCode === undefined || end.singleCode < item.singleCode) {
          throw new CelEvalError("Invalid character range in regex class");
        }
        const lo = item.singleCode;
        const hi = end.singleCode;
        preds.push((c) => c >= lo && c <= hi);
      } else {
        preds.push(item.pred);
      }
    }
    throw new CelEvalError("Invalid regex pattern: unterminated '['");
  }

  private readHexCode(digits: number, label: string): number {
    if (this.pos + digits > this.pattern.length) {
      throw new CelEvalError(`Invalid regex ${label} escape: expected ${digits} hex digits`);
    }
    const slice = this.pattern.slice(this.pos, this.pos + digits);
    for (let i = 0; i < digits; i++) {
      if (!isHexDigit(slice[i]!)) {
        throw new CelEvalError(`Invalid regex ${label} escape '\\${label}${slice}'`);
      }
    }
    this.pos += digits;
    return parseInt(slice, 16);
  }

  private readCharEscape(inCharClass: boolean): {
    readonly pred: (c: number) => boolean;
    readonly singleCode?: number;
  } {
    if (this.pos >= this.pattern.length) {
      throw new CelEvalError(
        inCharClass
          ? "Invalid regex pattern: trailing backslash in character class"
          : "Invalid regex pattern: trailing backslash",
      );
    }
    const esc = this.pattern[this.pos++]!;
    const shorthand = shorthandClassPred(esc);
    if (shorthand) return { pred: shorthand };
    if (esc === "n") return { pred: (c) => c === 10, singleCode: 10 };
    if (esc === "r") return { pred: (c) => c === 13, singleCode: 13 };
    if (esc === "t") return { pred: (c) => c === 9, singleCode: 9 };
    if (esc === "f") return { pred: (c) => c === 12, singleCode: 12 };
    if (esc === "v") return { pred: (c) => c === 11, singleCode: 11 };
    if (esc === "0") {
      const next = this.pattern[this.pos];
      if (next !== undefined && next >= "0" && next <= "7") {
        throw new CelEvalError("Octal regex escapes are not supported in CEL matches()");
      }
      return { pred: (c) => c === 0, singleCode: 0 };
    }
    if (esc === "x") {
      const code = this.readHexCode(2, "x");
      return { pred: (c) => c === code, singleCode: code };
    }
    if (esc === "u") {
      const code = this.readHexCode(4, "u");
      return { pred: (c) => c === code, singleCode: code };
    }
    if ((esc >= "1" && esc <= "9") || esc === "k") {
      throw new CelEvalError("Regex backreferences are not supported in linear-time CEL matches()");
    }
    if (isAsciiAlnum(esc)) {
      throw new CelEvalError(`Unsupported regex escape '\\${esc}' in linear-time CEL matches()`);
    }
    const code = esc.charCodeAt(0);
    return { pred: (c) => c === code, singleCode: code };
  }

  private parseAtomEscape(): RegexAst {
    if (this.pos >= this.pattern.length) {
      throw new CelEvalError("Invalid regex pattern: trailing backslash");
    }
    const peek = this.pattern[this.pos]!;
    if (peek === "A") {
      this.pos++;
      return { kind: "startAnchor" };
    }
    if (peek === "z") {
      this.pos++;
      return { kind: "endAnchor" };
    }
    if (peek === "b") {
      this.pos++;
      return { kind: "wordBoundary", negated: false };
    }
    if (peek === "B") {
      this.pos++;
      return { kind: "wordBoundary", negated: true };
    }
    const item = this.readCharEscape(false);
    return { kind: "char", pred: item.pred };
  }

  private readClassAtom(): { readonly pred: (c: number) => boolean; readonly singleCode?: number } {
    const ch = this.pattern[this.pos++]!;
    if (ch !== "\\") {
      const code = ch.charCodeAt(0);
      return { pred: (c) => c === code, singleCode: code };
    }
    return this.readCharEscape(true);
  }
}

function compileLinearRegex(pattern: string): CompiledLinearRegex {
  if (pattern.length > MAX_REGEX_PATTERN_LENGTH) {
    throw new CelEvalError(`Regex pattern exceeds maximum length (${MAX_REGEX_PATTERN_LENGTH})`);
  }
  const ast = new LinearRegexParser(pattern).parse();
  const states: NfaState[] = [];

  const addState = (state: NfaState): number => {
    if (states.length >= MAX_REGEX_STATES) {
      throw new CelEvalError(`Regex pattern exceeds maximum NFA state limit (${MAX_REGEX_STATES})`);
    }
    states.push(state);
    return states.length - 1;
  };

  const makeEps = (): number => addState({ kind: "eps", out: -1 });

  const patch = (idx: number, target: number): void => {
    const s = states[idx]!;
    if (
      s.kind === "eps" ||
      s.kind === "startAnchor" ||
      s.kind === "endAnchor" ||
      s.kind === "wordBoundary" ||
      s.kind === "char"
    ) {
      s.out = target;
    }
  };

  const build = (node: RegexAst): NfaFragment => {
    switch (node.kind) {
      case "empty": {
        const s = makeEps();
        return { start: s, end: s };
      }
      case "startAnchor": {
        const s = addState({ kind: "startAnchor", out: -1 });
        const end = makeEps();
        patch(s, end);
        return { start: s, end };
      }
      case "endAnchor": {
        const s = addState({ kind: "endAnchor", out: -1 });
        const end = makeEps();
        patch(s, end);
        return { start: s, end };
      }
      case "wordBoundary": {
        const s = addState({ kind: "wordBoundary", negated: node.negated, out: -1 });
        const end = makeEps();
        patch(s, end);
        return { start: s, end };
      }
      case "char": {
        const s = addState({ kind: "char", pred: node.pred, out: -1 });
        const end = makeEps();
        patch(s, end);
        return { start: s, end };
      }
      case "concat": {
        let frag = build(node.parts[0]!);
        for (let i = 1; i < node.parts.length; i++) {
          const next = build(node.parts[i]!);
          patch(frag.end, next.start);
          frag = { start: frag.start, end: next.end };
        }
        return frag;
      }
      case "alt": {
        const end = makeEps();
        let curStart = build(node.branches[node.branches.length - 1]!);
        patch(curStart.end, end);
        for (let i = node.branches.length - 2; i >= 0; i--) {
          const left = build(node.branches[i]!);
          patch(left.end, end);
          const split = addState({ kind: "split", out1: left.start, out2: curStart.start });
          curStart = { start: split, end };
        }
        return curStart;
      }
      case "repeat": {
        const parts: NfaFragment[] = [];
        for (let i = 0; i < node.min; i++) {
          parts.push(build(node.atom));
        }
        if (node.max === undefined) {
          const body = build(node.atom);
          const end = makeEps();
          const split = addState({ kind: "split", out1: body.start, out2: end });
          patch(body.end, split);
          parts.push({ start: split, end });
        } else {
          for (let i = node.min; i < node.max; i++) {
            const body = build(node.atom);
            const end = makeEps();
            const split = addState({ kind: "split", out1: body.start, out2: end });
            patch(body.end, end);
            parts.push({ start: split, end });
          }
        }
        if (parts.length === 0) {
          const s = makeEps();
          return { start: s, end: s };
        }
        let acc = parts[0]!;
        for (let i = 1; i < parts.length; i++) {
          patch(acc.end, parts[i]!.start);
          acc = { start: acc.start, end: parts[i]!.end };
        }
        return acc;
      }
    }
  };

  const body = build(ast);
  const matchState = addState({ kind: "match" });
  patch(body.end, matchState);
  return { states, start: body.start, matchState };
}

function testLinearRegex(compiled: CompiledLinearRegex, subject: string): boolean {
  const { states, start, matchState } = compiled;
  const seen = new Int32Array(states.length);
  let gen = 1;
  let current: number[] = [];
  let next: number[] = [];
  const stack: number[] = [];

  const addClosure = (target: number[], rootId: number, pos: number, len: number): void => {
    stack.length = 0;
    stack.push(rootId);
    while (stack.length > 0) {
      const id = stack.pop()!;
      if (id < 0 || seen[id] === gen) continue;
      seen[id] = gen;
      const s = states[id]!;
      switch (s.kind) {
        case "eps":
          stack.push(s.out);
          break;
        case "split":
          stack.push(s.out2, s.out1);
          break;
        case "startAnchor":
          if (pos === 0) stack.push(s.out);
          break;
        case "endAnchor":
          if (pos === len) stack.push(s.out);
          break;
        case "wordBoundary": {
          const before = pos > 0 && isWordCode(subject.charCodeAt(pos - 1));
          const after = pos < len && isWordCode(subject.charCodeAt(pos));
          const isBoundary = before !== after;
          if (s.negated ? !isBoundary : isBoundary) stack.push(s.out);
          break;
        }
        case "char":
        case "match":
          target.push(id);
          break;
      }
    }
  };

  const len = subject.length;
  for (let pos = 0; pos <= len; pos++) {
    addClosure(current, start, pos, len);
    for (let i = 0; i < current.length; i++) {
      if (current[i] === matchState) return true;
    }
    if (pos === len) break;
    const code = subject.charCodeAt(pos);
    next.length = 0;
    gen++;
    for (let i = 0; i < current.length; i++) {
      const s = states[current[i]!]!;
      if (s.kind === "char" && s.pred(code)) {
        addClosure(next, s.out, pos + 1, len);
      }
    }
    const tmp = current;
    current = next;
    next = tmp;
  }
  return false;
}

const regexCache = new Map<string, CompiledLinearRegex>();

function getCachedLinearRegex(pattern: string): CompiledLinearRegex {
  let compiled = regexCache.get(pattern);
  if (!compiled) {
    compiled = compileLinearRegex(pattern);
    if (regexCache.size > 512) regexCache.clear();
    regexCache.set(pattern, compiled);
  }
  return compiled;
}

const ipCache = new Map<string, CelIpAddress>();

export function parseIpAddress(raw: string): CelIpAddress {
  if (typeof raw !== "string" || raw.length < 2 || raw.length > MAX_IP_STRING_LENGTH) {
    throw new CelEvalError(
      `Invalid IP address '${typeof raw === "string" ? raw.slice(0, 64) : String(raw)}'`,
    );
  }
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
  if (typeof cidrRaw !== "string" || cidrRaw.length < 4 || cidrRaw.length > MAX_CIDR_STRING_LENGTH) {
    throw new CelEvalError(
      `Invalid CIDR '${typeof cidrRaw === "string" ? cidrRaw.slice(0, 64) : String(cidrRaw)}'`,
    );
  }
  const cached = cidrCache.get(cidrRaw);
  if (cached) return cached;
  const slashIdx = cidrRaw.indexOf("/");
  if (slashIdx <= 0) {
    throw new CelEvalError(`Invalid CIDR '${cidrRaw}'`);
  }
  const addrPart = cidrRaw.slice(0, slashIdx);
  const prefixStr = cidrRaw.slice(slashIdx + 1);
  if (prefixStr.length === 0 || prefixStr.length > 3) {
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
  /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d+))?(Z|z|[+-]\d{2}:\d{2})$/;

export function parseTimestamp(raw: string): CelTimestamp {
  if (typeof raw !== "string" || raw.length < 20 || raw.length > MAX_TIMESTAMP_STRING_LENGTH) {
    throw new CelEvalError(
      `Invalid RFC3339 timestamp '${typeof raw === "string" ? raw.slice(0, 64) : String(raw)}'`,
    );
  }
  const cached = timestampCache.get(raw);
  if (cached) return cached;
  const match = RFC3339_TIMESTAMP_RE.exec(raw);
  if (!match) {
    throw new CelEvalError(`Invalid RFC3339 timestamp '${raw}' (explicit timezone required)`);
  }
  const baseSeconds = `${match[1]!}${match[3]!}`;
  const wholeSecMs = Date.parse(baseSeconds);
  if (!Number.isFinite(wholeSecMs)) {
    throw new CelEvalError(`Invalid timestamp '${raw}'`);
  }
  const fracRaw = match[2];
  const subSecNs =
    fracRaw !== undefined && fracRaw.length > 0
      ? BigInt(fracRaw.slice(0, 9).padEnd(9, "0"))
      : 0n;
  const totalNs = BigInt(wholeSecMs) * NS_PER_MS + subSecNs;
  const ts = makeCelTimestampFromNs(totalNs);
  if (timestampCache.size > 2048) timestampCache.clear();
  timestampCache.set(raw, ts);
  return ts;
}

const DURATION_UNIT_NS: Readonly<Record<string, bigint>> = {
  ns: 1n,
  us: 1_000n,
  "µs": 1_000n,
  ms: 1_000_000n,
  s: 1_000_000_000n,
  m: 60_000_000_000n,
  h: 3_600_000_000_000n,
};

const durationCache = new Map<string, CelDuration>();

export function parseDuration(raw: string): CelDuration {
  if (typeof raw !== "string" || raw.length === 0 || raw.length > 256) {
    throw new CelEvalError(
      `Invalid duration '${typeof raw === "string" ? raw.slice(0, 64) : String(raw)}'`,
    );
  }
  const cached = durationCache.get(raw);
  if (cached) return cached;
  let s = raw.trim();
  let sign = 1n;
  if (s.startsWith("-")) {
    sign = -1n;
    s = s.slice(1);
  } else if (s.startsWith("+")) {
    s = s.slice(1);
  }
  const regex = /(\d+)(?:\.(\d+))?(ns|us|µs|ms|s|m|h)/g;
  let totalNs = 0n;
  let matchedLen = 0;
  for (const match of s.matchAll(regex)) {
    matchedLen += match[0].length;
    const intPart = match[1]!;
    const fracPart = match[2];
    const unit = match[3]!;
    const unitNs = DURATION_UNIT_NS[unit]!;
    if (intPart.length > 25) {
      throw new CelEvalError(`Duration '${raw}' out of representable range`);
    }
    totalNs += BigInt(intPart) * unitNs;
    if (fracPart !== undefined && fracPart.length > 0) {
      const clipped = fracPart.slice(0, 15);
      totalNs += (BigInt(clipped) * unitNs) / 10n ** BigInt(clipped.length);
    }
    if (totalNs > MAX_DURATION_NS) {
      throw new CelEvalError(`Duration '${raw}' out of representable range`);
    }
  }
  if (matchedLen !== s.length || matchedLen === 0) {
    throw new CelEvalError(`Invalid duration '${raw}'`);
  }
  const res = makeCelDurationFromNs(sign * totalNs);
  if (durationCache.size > 2048) durationCache.clear();
  durationCache.set(raw, res);
  return res;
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

function readCelHexEscape(src: string, start: number, digits: number, label: string): number {
  if (start + digits > src.length) {
    throw new CelEvalError(`Invalid CEL string escape '\\${label}': expected ${digits} hex digits`);
  }
  const slice = src.slice(start, start + digits);
  for (let j = 0; j < digits; j++) {
    if (!isHexDigit(slice[j]!)) {
      throw new CelEvalError(`Invalid CEL string escape '\\${label}${slice}'`);
    }
  }
  return parseInt(slice, 16);
}

function tokenizeCel(src: string): CelToken[] {
  if (src.length > MAX_CEL_STRING_LENGTH) {
    throw new CelEvalError(`CEL expression exceeds maximum length (${MAX_CEL_STRING_LENGTH})`);
  }
  const tokens: CelToken[] = [];
  let i = 0;
  while (i < src.length) {
    const ch = src[i]!;
    if (/\s/.test(ch)) {
      i++;
      continue;
    }
    if ((ch === "r" || ch === "R") && (src[i + 1] === "'" || src[i + 1] === '"')) {
      const quote = src[i + 1]!;
      i += 2;
      let out = "";
      let closed = false;
      while (i < src.length) {
        const c = src[i]!;
        if (c === "\n" || c === "\r") {
          throw new CelEvalError("Unescaped newline in raw string literal");
        }
        if (c === quote) {
          i++;
          closed = true;
          break;
        }
        out += c;
        i++;
      }
      if (!closed) throw new CelEvalError("Unterminated raw string literal");
      tokens.push({ kind: "string", value: out });
      continue;
    }
    if (ch === "'" || ch === '"') {
      const quote = ch;
      i++;
      let out = "";
      let closed = false;
      while (i < src.length) {
        const c = src[i]!;
        if (c === "\n" || c === "\r") {
          throw new CelEvalError("Unescaped newline in string literal");
        }
        if (c === "\\") {
          i++;
          if (i >= src.length) throw new CelEvalError("Unterminated escape in string literal");
          const esc = src[i]!;
          if (esc === "\\") { out += "\\"; i++; }
          else if (esc === '"') { out += '"'; i++; }
          else if (esc === "'") { out += "'"; i++; }
          else if (esc === "`") { out += "`"; i++; }
          else if (esc === "?") { out += "?"; i++; }
          else if (esc === "a") { out += "\x07"; i++; }
          else if (esc === "b") { out += "\b"; i++; }
          else if (esc === "f") { out += "\f"; i++; }
          else if (esc === "n") { out += "\n"; i++; }
          else if (esc === "r") { out += "\r"; i++; }
          else if (esc === "t") { out += "\t"; i++; }
          else if (esc === "v") { out += "\v"; i++; }
          else if (esc === "x" || esc === "X") {
            const code = readCelHexEscape(src, i + 1, 2, esc);
            out += String.fromCharCode(code);
            i += 3;
          } else if (esc === "u") {
            const code = readCelHexEscape(src, i + 1, 4, "u");
            if (code >= 0xd800 && code <= 0xdfff) {
              throw new CelEvalError(`Invalid Unicode surrogate escape '\\u${src.slice(i + 1, i + 5)}'`);
            }
            out += String.fromCodePoint(code);
            i += 5;
          } else if (esc === "U") {
            const code = readCelHexEscape(src, i + 1, 8, "U");
            if (code > 0x10ffff || (code >= 0xd800 && code <= 0xdfff)) {
              throw new CelEvalError(`Invalid Unicode escape '\\U${src.slice(i + 1, i + 9)}'`);
            }
            out += String.fromCodePoint(code);
            i += 9;
          } else if (esc >= "0" && esc <= "3") {
            const oct = src.slice(i, i + 3);
            if (oct.length < 3 || !/^[0-3][0-7]{2}$/.test(oct)) {
              throw new CelEvalError(`Invalid octal escape '\\${oct}' in CEL string literal`);
            }
            out += String.fromCharCode(parseInt(oct, 8));
            i += 3;
          } else {
            throw new CelEvalError(`Invalid escape sequence '\\${esc}' in CEL string literal`);
          }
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
const MAX_CEL_COLLECTION_SIZE = 4_096;
const MAX_CEL_STRING_LENGTH = 16_384;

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

  private checkChainDepth(chain: number): void {
    if (chain + this.depth > MAX_CEL_AST_DEPTH) {
      throw new CelEvalError(`CEL expression exceeds maximum nesting depth (${MAX_CEL_AST_DEPTH})`);
    }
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
      this.checkChainDepth(++chain);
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
      this.checkChainDepth(++chain);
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
        this.checkChainDepth(++chain);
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
      this.checkChainDepth(++chain);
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
      this.checkChainDepth(++chain);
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
        this.checkChainDepth(++chain);
        this.consume();
        const field = this.expect("ident").value;
        if (this.peek().kind === "lparen") {
          const args = this.parseArgList();
          node = { kind: "method", target: node, method: field, args };
        } else {
          node = { kind: "member", target: node, field };
        }
      } else if (this.peek().kind === "lbracket") {
        this.checkChainDepth(++chain);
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

const BUILTIN_ARITIES = new Map<string, number>([
  ["timestamp", 1],
  ["duration", 1],
  ["ipaddress", 1],
  ["int", 1],
  ["uint", 1],
  ["double", 1],
  ["string", 1],
  ["bool", 1],
  ["size", 1],
  ["has", 1],
]);

const METHOD_ARITIES = new Map<string, number>([
  ["in_cidr", 1],
  ["getFullYear", 0],
  ["getMonth", 0],
  ["getDate", 0],
  ["getDayOfWeek", 0],
  ["getHours", 0],
  ["getMinutes", 0],
  ["getSeconds", 0],
  ["getMilliseconds", 0],
  ["contains", 1],
  ["startsWith", 1],
  ["endsWith", 1],
  ["matches", 1],
  ["size", 0],
]);

const COMPREHENSION_MACROS = new Set(["exists", "all", "filter", "exists_one", "map"]);

function forEachCelChild(ast: CelAst, visit: (child: CelAst) => void): void {
  switch (ast.kind) {
    case "literal":
    case "ident":
      return;
    case "list":
      for (const item of ast.items) visit(item);
      return;
    case "map":
      for (const e of ast.entries) {
        visit(e.key);
        visit(e.value);
      }
      return;
    case "unary":
      visit(ast.expr);
      return;
    case "binary":
      visit(ast.lhs);
      visit(ast.rhs);
      return;
    case "ternary":
      visit(ast.cond);
      visit(ast.whenTrue);
      visit(ast.whenFalse);
      return;
    case "call":
      for (const a of ast.args) visit(a);
      return;
    case "member":
      visit(ast.target);
      return;
    case "index":
      visit(ast.target);
      visit(ast.index);
      return;
    case "method":
      visit(ast.target);
      for (const a of ast.args) visit(a);
      return;
  }
}

function collectFreeIdentifiers(ast: CelAst, bound: ReadonlySet<string>, out: Set<string>): void {
  if (ast.kind === "ident") {
    if (!bound.has(ast.name) && !BUILTIN_ARITIES.has(ast.name)) {
      out.add(ast.name);
    }
    return;
  }
  if (
    ast.kind === "method" &&
    COMPREHENSION_MACROS.has(ast.method) &&
    ast.args.length === 2 &&
    ast.args[0]!.kind === "ident"
  ) {
    collectFreeIdentifiers(ast.target, bound, out);
    const nextBound = new Set(bound);
    nextBound.add(ast.args[0]!.name);
    collectFreeIdentifiers(ast.args[1]!, nextBound, out);
    return;
  }
  forEachCelChild(ast, (child) => collectFreeIdentifiers(child, bound, out));
}

function validateStaticCel(ast: CelAst): void {
  if (ast.kind === "call") {
    const expected = BUILTIN_ARITIES.get(ast.fn);
    if (expected === undefined) {
      throw new CelEvalError(`Unknown CEL function '${ast.fn}'`);
    }
    if (ast.args.length !== expected) {
      throw new CelEvalError(
        `CEL function '${ast.fn}' expects ${expected} argument(s), got ${ast.args.length}`,
      );
    }
    if (ast.fn === "has" && ast.args[0]!.kind !== "member") {
      throw new CelEvalError("has() macro expects a single member selection (e.g. has(m.field))");
    }
  } else if (ast.kind === "method") {
    if (COMPREHENSION_MACROS.has(ast.method)) {
      if (ast.args.length !== 2 || ast.args[0]!.kind !== "ident") {
        throw new CelEvalError(`Macro '${ast.method}' expects (ident, expr)`);
      }
    } else {
      const expected = METHOD_ARITIES.get(ast.method);
      if (expected === undefined) {
        throw new CelEvalError(`Unknown CEL method '${ast.method}'`);
      }
      if (ast.args.length !== expected) {
        throw new CelEvalError(
          `CEL method '${ast.method}' expects ${expected} argument(s), got ${ast.args.length}`,
        );
      }
      if (
        ast.method === "matches" &&
        ast.args[0]!.kind === "literal" &&
        typeof ast.args[0]!.value === "string"
      ) {
        getCachedLinearRegex(ast.args[0]!.value);
      }
    }
  }
  forEachCelChild(ast, validateStaticCel);
}

export function validateCelExpression(
  expression: string,
  declaredParameters?: Readonly<Record<string, ConditionParamType>>,
): void {
  const ast = parseCelCached(expression);
  validateStaticCel(ast);
  if (declaredParameters) {
    const free = new Set<string>();
    collectFreeIdentifiers(ast, new Set(), free);
    for (const ident of free) {
      if (!Object.hasOwn(declaredParameters, ident)) {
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

interface EvalBudget {
  steps: number;
  regexWork: number;
  /** Set while the evaluation should record deadlines (see `ClockTracker`). */
  clock?: ClockTrace;
}

function chargeWork(budget: EvalBudget, cost: number): void {
  budget.steps += cost;
  if (budget.steps > MAX_CEL_EVAL_STEPS) {
    throw new CelEvalError(`CEL evaluation exceeded work budget (${MAX_CEL_EVAL_STEPS})`);
  }
}

function assertFiniteNumber(n: number, op: string): number {
  if (!Number.isFinite(n)) {
    throw new CelEvalError(`Non-finite numeric result in '${op}'`);
  }
  return n === 0 ? 0 : n;
}

function requireMapKey(key: CelValue, context: string): string {
  if (typeof key !== "string") {
    throw new CelEvalError(`${context} expects string map key`);
  }
  if (key.length > MAX_CEL_STRING_LENGTH) {
    throw new CelEvalError(`${context} key exceeds maximum string length (${MAX_CEL_STRING_LENGTH})`);
  }
  return key;
}

function coerceAnyValue(
  name: string,
  raw: unknown,
  budget: EvalBudget,
  depth: number,
  ancestors: Set<object>,
): CelValue {
  if (depth > MAX_CEL_AST_DEPTH) {
    throw new CelEvalError(`Parameter '${name}' exceeds maximum nesting depth (${MAX_CEL_AST_DEPTH})`);
  }
  chargeWork(budget, 1);
  if (raw === null || typeof raw === "boolean") return raw;
  if (typeof raw === "string") {
    if (raw.length > MAX_CEL_STRING_LENGTH) {
      throw new CelEvalError(`Parameter '${name}' exceeds maximum string length (${MAX_CEL_STRING_LENGTH})`);
    }
    return raw;
  }
  if (typeof raw === "number") {
    if (!Number.isFinite(raw)) {
      throw new CelEvalError(`Parameter '${name}' must be a finite number`);
    }
    return raw === 0 ? 0 : raw;
  }
  if (isCelTimestamp(raw) || isCelDuration(raw) || isCelIpAddress(raw)) return raw;
  if (raw instanceof Date && Number.isFinite(raw.getTime())) {
    return makeCelTimestampFromMs(raw.getTime());
  }
  if (Array.isArray(raw)) {
    if (raw.length > MAX_CEL_COLLECTION_SIZE) {
      throw new CelEvalError(
        `Parameter '${name}' list length (${raw.length}) exceeds maximum (${MAX_CEL_COLLECTION_SIZE})`,
      );
    }
    if (ancestors.has(raw)) {
      throw new CelEvalError(`Parameter '${name}' cannot contain circular references`);
    }
    ancestors.add(raw);
    const out: CelValue[] = new Array(raw.length);
    for (let i = 0; i < raw.length; i++) {
      out[i] = coerceAnyValue(`${name}[${i}]`, raw[i], budget, depth + 1, ancestors);
    }
    ancestors.delete(raw);
    return out;
  }
  if (isCelMap(raw)) {
    const proto = Object.getPrototypeOf(raw);
    if (proto !== Object.prototype && proto !== null) {
      throw new CelEvalError(`Parameter '${name}' expects plain object map`);
    }
    if (ancestors.has(raw)) {
      throw new CelEvalError(`Parameter '${name}' cannot contain circular references`);
    }
    const entries = Object.entries(raw as Record<string, unknown>);
    if (entries.length > MAX_CEL_COLLECTION_SIZE) {
      throw new CelEvalError(
        `Parameter '${name}' map size (${entries.length}) exceeds maximum (${MAX_CEL_COLLECTION_SIZE})`,
      );
    }
    ancestors.add(raw);
    const out = Object.create(null) as Record<string, CelValue>;
    for (let i = 0; i < entries.length; i++) {
      const [k, v] = entries[i]!;
      if (k.length > MAX_CEL_STRING_LENGTH) {
        throw new CelEvalError(
          `Parameter '${name}' map key exceeds maximum string length (${MAX_CEL_STRING_LENGTH})`,
        );
      }
      out[k] = coerceAnyValue(`${name}.${k}`, v, budget, depth + 1, ancestors);
    }
    ancestors.delete(raw);
    return out;
  }
  throw new CelEvalError(`Unsupported value for parameter '${name}'`);
}

function coerceParamValue(
  name: string,
  raw: unknown,
  paramType: ConditionParamType,
  budget: EvalBudget,
  depth = 0,
): CelValue {
  if (depth > MAX_CEL_AST_DEPTH) {
    throw new CelEvalError(`Parameter '${name}' exceeds maximum nesting depth (${MAX_CEL_AST_DEPTH})`);
  }
  chargeWork(budget, 1);
  if (typeof raw === "string" && raw.length > MAX_CEL_STRING_LENGTH) {
    throw new CelEvalError(
      `Parameter '${name}' exceeds maximum string length (${MAX_CEL_STRING_LENGTH})`,
    );
  }
  const t = paramType.typeName.toLowerCase();
  switch (t) {
    case "any":
      return coerceAnyValue(name, raw, budget, depth, new Set());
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
        return raw === 0 ? 0 : raw;
      }
      if (typeof raw === "string" && raw.length <= 32 && /^-?\d+$/.test(raw)) {
        const n = Number(raw);
        if (Number.isSafeInteger(n)) return n === 0 ? 0 : n;
      }
      throw new CelEvalError(`Parameter '${name}' expects int`);
    }
    case "uint": {
      if (typeof raw === "number" && Number.isInteger(raw) && raw >= 0 && Number.isSafeInteger(raw)) {
        return raw === 0 ? 0 : raw;
      }
      if (typeof raw === "string" && raw.length <= 32 && /^\d+$/.test(raw)) {
        const n = Number(raw);
        if (Number.isSafeInteger(n)) return n === 0 ? 0 : n;
      }
      throw new CelEvalError(`Parameter '${name}' expects uint`);
    }
    case "double": {
      if (typeof raw === "number") {
        if (!Number.isFinite(raw)) {
          throw new CelEvalError(`Parameter '${name}' must be a finite double`);
        }
        return raw === 0 ? 0 : raw;
      }
      throw new CelEvalError(`Parameter '${name}' expects double, got ${typeof raw}`);
    }
    case "timestamp":
      if (isCelTimestamp(raw)) return raw;
      if (raw instanceof Date && Number.isFinite(raw.getTime())) {
        return makeCelTimestampFromMs(raw.getTime());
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
      if (raw.length > MAX_CEL_COLLECTION_SIZE) {
        throw new CelEvalError(
          `Parameter '${name}' list length (${raw.length}) exceeds maximum (${MAX_CEL_COLLECTION_SIZE})`,
        );
      }
      const elemType = paramType.genericTypes?.[0];
      if (!elemType) {
        return coerceAnyValue(name, raw, budget, depth, new Set());
      }
      if (elemType.typeName === "string") {
        chargeWork(budget, raw.length);
        for (let i = 0; i < raw.length; i++) {
          const el = raw[i];
          if (typeof el !== "string") {
            throw new CelEvalError(`Parameter '${name}[${i}]' expects string`);
          }
          if (el.length > MAX_CEL_STRING_LENGTH) {
            throw new CelEvalError(
              `Parameter '${name}[${i}]' exceeds maximum string length (${MAX_CEL_STRING_LENGTH})`,
            );
          }
        }
        return raw as CelValue[];
      }
      if (elemType.typeName === "bool") {
        chargeWork(budget, raw.length);
        for (let i = 0; i < raw.length; i++) {
          if (typeof raw[i] !== "boolean") {
            throw new CelEvalError(`Parameter '${name}[${i}]' expects bool`);
          }
        }
        return raw as CelValue[];
      }
      const out: CelValue[] = new Array(raw.length);
      for (let i = 0; i < raw.length; i++) {
        out[i] = coerceParamValue(`${name}[${i}]`, raw[i], elemType, budget, depth + 1);
      }
      return out;
    }
    case "map": {
      if (!isCelMap(raw)) {
        throw new CelEvalError(`Parameter '${name}' expects map`);
      }
      const proto = Object.getPrototypeOf(raw);
      if (proto !== Object.prototype && proto !== null) {
        throw new CelEvalError(`Parameter '${name}' expects plain object map`);
      }
      const valType = paramType.genericTypes?.[0];
      const entries = Object.entries(raw as Record<string, unknown>);
      if (entries.length > MAX_CEL_COLLECTION_SIZE) {
        throw new CelEvalError(
          `Parameter '${name}' map size (${entries.length}) exceeds maximum (${MAX_CEL_COLLECTION_SIZE})`,
        );
      }
      const coerced = Object.create(null) as Record<string, CelValue>;
      for (let i = 0; i < entries.length; i++) {
        const [k, v] = entries[i]!;
        if (k.length > MAX_CEL_STRING_LENGTH) {
          throw new CelEvalError(
            `Parameter '${name}' map key exceeds maximum string length (${MAX_CEL_STRING_LENGTH})`,
          );
        }
        coerced[k] = valType
          ? coerceParamValue(`${name}.${k}`, v, valType, budget, depth + 1)
          : coerceAnyValue(`${name}.${k}`, v, budget, depth + 1, new Set());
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

function celEqual(a: CelValue, b: CelValue, budget: EvalBudget, depth = 0): boolean {
  if (depth > MAX_CEL_AST_DEPTH) {
    throw new CelEvalError(`CEL equality comparison exceeded maximum depth (${MAX_CEL_AST_DEPTH})`);
  }
  chargeWork(budget, 1);
  if (typeof a !== "object" || a === null || typeof b !== "object" || b === null) {
    return a === b;
  }
  if (isCelTimestamp(a) && isCelTimestamp(b)) return a.ns === b.ns;
  if (isCelDuration(a) && isCelDuration(b)) return a.ns === b.ns;
  if (isCelIpAddress(a) && isCelIpAddress(b)) {
    return a.version === b.version && (a.version === 4 ? a.v4 === b.v4 : a.bits === b.bits);
  }
  if (Array.isArray(a) && Array.isArray(b)) {
    if (a.length !== b.length) return false;
    for (let i = 0; i < a.length; i++) {
      if (!celEqual(a[i]!, b[i]!, budget, depth + 1)) return false;
    }
    return true;
  }
  if (isCelMap(a) && isCelMap(b)) {
    const keysA = Object.keys(a);
    const keysB = Object.keys(b);
    chargeWork(budget, Math.max(1, keysA.length + keysB.length));
    if (keysA.length !== keysB.length) return false;
    for (let i = 0; i < keysA.length; i++) {
      const k = keysA[i]!;
      if (!Object.hasOwn(b, k)) return false;
      if (!celEqual(a[k]!, b[k]!, budget, depth + 1)) return false;
    }
    return true;
  }
  return a === b;
}

function celCompare(a: CelValue, b: CelValue): number {
  if (typeof a === "number" && typeof b === "number") {
    if (!Number.isFinite(a) || !Number.isFinite(b)) {
      throw new CelEvalError("Cannot compare non-finite number");
    }
    return a < b ? -1 : a > b ? 1 : 0;
  }
  if (typeof a === "string" && typeof b === "string") return a < b ? -1 : a > b ? 1 : 0;
  if (isCelTimestamp(a) && isCelTimestamp(b)) return a.ns < b.ns ? -1 : a.ns > b.ns ? 1 : 0;
  if (isCelDuration(a) && isCelDuration(b)) return a.ns < b.ns ? -1 : a.ns > b.ns ? 1 : 0;
  throw new CelEvalError("Incompatible types for relational comparison");
}

const STRICT_INT_STRING_RE = /^[+-]?\d+$/;
const STRICT_UINT_STRING_RE = /^\+?\d+$/;
const STRICT_DOUBLE_STRING_RE = /^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?$/;

function convertToCelNumber(fn: "int" | "uint" | "double", value: CelValue): number {
  if (typeof value === "string" && value.length > 128) {
    throw new CelEvalError(`Cannot convert string to ${fn}`);
  }
  if (fn === "double") {
    if (typeof value === "number") {
      if (!Number.isFinite(value)) throw new CelEvalError("Cannot convert non-finite number to double");
      return value === 0 ? 0 : value;
    }
    if (typeof value === "string" && STRICT_DOUBLE_STRING_RE.test(value)) {
      const n = Number(value);
      if (Number.isFinite(n)) return n === 0 ? 0 : n;
    }
    throw new CelEvalError("Cannot convert value to double");
  }
  if (fn === "int" && isCelTimestamp(value)) {
    const secs = Number(floorDivBigInt(value.ns, NS_PER_SEC));
    return secs === 0 ? 0 : secs;
  }
  let n: number;
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new CelEvalError(`Cannot convert non-finite number to ${fn}`);
    if (fn === "uint" && value < 0) {
      throw new CelEvalError("Cannot convert negative number to uint");
    }
    n = Math.trunc(value);
  } else if (typeof value === "string") {
    const pattern = fn === "uint" ? STRICT_UINT_STRING_RE : STRICT_INT_STRING_RE;
    if (!pattern.test(value)) throw new CelEvalError(`Cannot convert string '${value}' to ${fn}`);
    n = Number(value);
  } else {
    throw new CelEvalError(`Cannot convert value to ${fn}`);
  }
  if (!Number.isSafeInteger(n)) throw new CelEvalError(`Cannot convert to ${fn}`);
  if (fn === "uint" && n < 0) {
    throw new CelEvalError("Cannot convert negative number to uint");
  }
  return n === 0 ? 0 : n;
}

function formatCelTimestamp(ts: CelTimestamp): string {
  const wholeSec = floorDivBigInt(ts.ns, NS_PER_SEC);
  const subSecNs = ts.ns - wholeSec * NS_PER_SEC;
  if (subSecNs % NS_PER_MS === 0n) {
    return new Date(ts.ms).toISOString();
  }
  const iso = new Date(Number(wholeSec) * 1000).toISOString();
  const base = iso.slice(0, -5);
  const frac = subSecNs.toString().padStart(9, "0").replace(/0+$/, "");
  return `${base}.${frac}Z`;
}

function formatCelDuration(ns: bigint): string {
  if (ns > MAX_DURATION_NS || ns < -MAX_DURATION_NS) {
    throw new CelEvalError("Cannot convert out-of-range duration to string");
  }
  if (ns === 0n) return "0s";
  const sign = ns < 0n ? "-" : "";
  const abs = ns < 0n ? -ns : ns;
  const whole = abs / NS_PER_SEC;
  const frac = abs % NS_PER_SEC;
  if (frac === 0n) return `${sign}${whole.toString()}s`;
  const fracStr = frac.toString().padStart(9, "0").replace(/0+$/, "");
  return `${sign}${whole.toString()}.${fracStr}s`;
}

function convertToCelString(value: CelValue): string {
  if (typeof value === "string") return value;
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new CelEvalError("Cannot convert non-finite number to string");
    return String(value === 0 ? 0 : value);
  }
  if (isCelTimestamp(value)) return formatCelTimestamp(value);
  if (isCelDuration(value)) return formatCelDuration(value.ns);
  if (isCelIpAddress(value)) return value.raw;
  throw new CelEvalError("Cannot convert value to string");
}

function evalBinaryExpr(
  ast: Extract<CelAst, { readonly kind: "binary" }>,
  env: Record<string, CelValue>,
  budget: EvalBudget,
  nextDepth: number,
): CelValue {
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
  if (budget.clock !== undefined) budget.clock.observe(ast, l, r, env);
  switch (ast.op) {
    case "==": return celEqual(l, r, budget);
    case "!=": return !celEqual(l, r, budget);
    case "<": return celCompare(l, r) < 0;
    case "<=": return celCompare(l, r) <= 0;
    case ">": return celCompare(l, r) > 0;
    case ">=": return celCompare(l, r) >= 0;
    case "in": {
      if (Array.isArray(r)) {
        for (let i = 0; i < r.length; i++) {
          if (celEqual(l, r[i]!, budget)) return true;
        }
        return false;
      }
      if (isCelMap(r)) {
        return Object.hasOwn(r, requireMapKey(l, "Operator 'in' on map"));
      }
      throw new CelEvalError("Operator 'in' expects list or map on RHS");
    }
    case "+": {
      if (typeof l === "number" && typeof r === "number") return assertFiniteNumber(l + r, "+");
      if (typeof l === "string" && typeof r === "string") {
        const totalLen = l.length + r.length;
        if (totalLen > MAX_CEL_STRING_LENGTH) {
          throw new CelEvalError(
            `CEL string length (${totalLen}) exceeds maximum (${MAX_CEL_STRING_LENGTH})`,
          );
        }
        chargeWork(budget, Math.ceil(totalLen / 64));
        return l + r;
      }
      if (Array.isArray(l) && Array.isArray(r)) {
        const totalLen = l.length + r.length;
        if (totalLen > MAX_CEL_COLLECTION_SIZE) {
          throw new CelEvalError(
            `CEL list size (${totalLen}) exceeds maximum (${MAX_CEL_COLLECTION_SIZE})`,
          );
        }
        chargeWork(budget, totalLen);
        return [...l, ...r];
      }
      if (isCelTimestamp(l) && isCelDuration(r)) return makeCelTimestampFromNs(l.ns + r.ns);
      if (isCelDuration(l) && isCelTimestamp(r)) return makeCelTimestampFromNs(l.ns + r.ns);
      if (isCelDuration(l) && isCelDuration(r)) return makeCelDurationFromNs(l.ns + r.ns);
      throw new CelEvalError("Incompatible types for '+'");
    }
    case "-": {
      if (typeof l === "number" && typeof r === "number") return assertFiniteNumber(l - r, "-");
      if (isCelTimestamp(l) && isCelDuration(r)) return makeCelTimestampFromNs(l.ns - r.ns);
      if (isCelTimestamp(l) && isCelTimestamp(r)) return makeCelDurationFromNs(l.ns - r.ns);
      if (isCelDuration(l) && isCelDuration(r)) return makeCelDurationFromNs(l.ns - r.ns);
      throw new CelEvalError("Incompatible types for '-'");
    }
    case "*":
      if (typeof l === "number" && typeof r === "number") return assertFiniteNumber(l * r, "*");
      throw new CelEvalError("Incompatible types for '*'");
    case "/":
      if (typeof l === "number" && typeof r === "number") {
        if (r === 0) throw new CelEvalError("Division by zero");
        return assertFiniteNumber(l / r, "/");
      }
      throw new CelEvalError("Incompatible types for '/'");
    case "%":
      if (typeof l === "number" && typeof r === "number") {
        if (r === 0) throw new CelEvalError("Modulo by zero");
        return assertFiniteNumber(l % r, "%");
      }
      throw new CelEvalError("Incompatible types for '%'");
    default:
      throw new CelEvalError(`Unknown binary operator '${ast.op}'`);
  }
}

function evalCallExpr(
  ast: Extract<CelAst, { readonly kind: "call" }>,
  env: Record<string, CelValue>,
  budget: EvalBudget,
  nextDepth: number,
): CelValue {
  const expectedArity = BUILTIN_ARITIES.get(ast.fn);
  if (expectedArity === undefined) {
    throw new CelEvalError(`Unknown CEL function '${ast.fn}'`);
  }
  if (ast.args.length !== expectedArity) {
    throw new CelEvalError(
      `CEL function '${ast.fn}' expects ${expectedArity} argument(s), got ${ast.args.length}`,
    );
  }
  if (ast.fn === "has") {
    if (ast.args[0]!.kind !== "member") {
      throw new CelEvalError("has() macro expects a single member selection (e.g. has(m.field))");
    }
    const memberNode = ast.args[0]!;
    const target = evalCelAst(memberNode.target, env, budget, nextDepth);
    return isCelMap(target) ? Object.hasOwn(target, memberNode.field) : false;
  }
  const arg0 = evalCelAst(ast.args[0]!, env, budget, nextDepth);
  switch (ast.fn) {
    case "timestamp":
      if (typeof arg0 !== "string") {
        throw new CelEvalError("timestamp() requires 1 string argument");
      }
      return parseTimestamp(arg0);
    case "duration":
      if (typeof arg0 !== "string") {
        throw new CelEvalError("duration() requires 1 string argument");
      }
      return parseDuration(arg0);
    case "ipaddress":
      if (typeof arg0 !== "string") {
        throw new CelEvalError("ipaddress() requires 1 string argument");
      }
      return parseIpAddress(arg0);
    case "size": {
      if (typeof arg0 === "string" || Array.isArray(arg0)) return arg0.length;
      if (isCelMap(arg0)) {
        const keys = Object.keys(arg0);
        chargeWork(budget, keys.length);
        return keys.length;
      }
      throw new CelEvalError("size() expects string, list, or map");
    }
    case "int":
    case "uint":
    case "double":
      return convertToCelNumber(ast.fn, arg0);
    case "string":
      return convertToCelString(arg0);
    case "bool":
      if (typeof arg0 === "boolean") return arg0;
      if (arg0 === "true") return true;
      if (arg0 === "false") return false;
      throw new CelEvalError("Cannot convert to bool");
    default:
      throw new CelEvalError(`Unknown CEL function '${ast.fn}'`);
  }
}

function evalBoolPredicate(
  body: CelAst,
  env: Record<string, CelValue>,
  budget: EvalBudget,
  nextDepth: number,
  macroName: string,
): boolean {
  const result = evalCelAst(body, env, budget, nextDepth);
  if (typeof result !== "boolean") {
    throw new CelEvalError(`Macro '${macroName}' predicate must evaluate to bool`);
  }
  return result;
}

function evalComprehensionMacro(
  ast: Extract<CelAst, { readonly kind: "method" }>,
  target: CelValue,
  env: Record<string, CelValue>,
  budget: EvalBudget,
  nextDepth: number,
): CelValue {
  if (ast.args.length !== 2 || ast.args[0]!.kind !== "ident") {
    throw new CelEvalError(`Macro '${ast.method}' expects (ident, expr)`);
  }
  const varName = ast.args[0]!.name;
  const body = ast.args[1]!;
  let items: readonly CelValue[];
  if (Array.isArray(target)) {
    if (target.length > MAX_CEL_COLLECTION_SIZE) {
      throw new CelEvalError(
        `Macro '${ast.method}' target length (${target.length}) exceeds maximum (${MAX_CEL_COLLECTION_SIZE})`,
      );
    }
    chargeWork(budget, target.length);
    items = target;
  } else if (isCelMap(target)) {
    const keys = Object.keys(target);
    if (keys.length > MAX_CEL_COLLECTION_SIZE) {
      throw new CelEvalError(
        `Macro '${ast.method}' target size (${keys.length}) exceeds maximum (${MAX_CEL_COLLECTION_SIZE})`,
      );
    }
    chargeWork(budget, keys.length);
    items = keys;
  } else {
    throw new CelEvalError(`Macro '${ast.method}' requires list or map`);
  }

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
        if (evalBoolPredicate(body, env, budget, nextDepth, "filter")) out.push(items[i]!);
      }
      return out;
    }
    if (ast.method === "exists") {
      for (let i = 0; i < items.length; i++) {
        env[varName] = items[i]!;
        if (evalBoolPredicate(body, env, budget, nextDepth, "exists")) return true;
      }
      return false;
    }
    if (ast.method === "all") {
      for (let i = 0; i < items.length; i++) {
        env[varName] = items[i]!;
        if (!evalBoolPredicate(body, env, budget, nextDepth, "all")) return false;
      }
      return true;
    }
    let matches = 0;
    for (let i = 0; i < items.length; i++) {
      env[varName] = items[i]!;
      if (evalBoolPredicate(body, env, budget, nextDepth, "exists_one")) matches++;
    }
    return matches === 1;
  } finally {
    if (hadPrev) env[varName] = prevVal!;
    else delete env[varName];
  }
}

function evalMethodExpr(
  ast: Extract<CelAst, { readonly kind: "method" }>,
  env: Record<string, CelValue>,
  budget: EvalBudget,
  nextDepth: number,
): CelValue {
  const target = evalCelAst(ast.target, env, budget, nextDepth);
  if (COMPREHENSION_MACROS.has(ast.method)) {
    return evalComprehensionMacro(ast, target, env, budget, nextDepth);
  }
  const expectedArity = METHOD_ARITIES.get(ast.method);
  if (expectedArity === undefined) {
    throw new CelEvalError(`Unknown CEL method '${ast.method}'`);
  }
  if (ast.args.length !== expectedArity) {
    throw new CelEvalError(
      `CEL method '${ast.method}' expects ${expectedArity} argument(s), got ${ast.args.length}`,
    );
  }
  const arg0 = expectedArity === 1 ? evalCelAst(ast.args[0]!, env, budget, nextDepth) : undefined;
  switch (ast.method) {
    case "in_cidr": {
      if (!isCelIpAddress(target) || typeof arg0 !== "string") {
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
      if (isCelDuration(target)) return Number(target.ns / 3_600_000_000_000n);
      throw new CelEvalError("getHours() requires timestamp or duration");
    case "getMinutes":
      if (isCelTimestamp(target)) return new Date(target.ms).getUTCMinutes();
      if (isCelDuration(target)) return Number(target.ns / 60_000_000_000n);
      throw new CelEvalError("getMinutes() requires timestamp or duration");
    case "getSeconds":
      if (isCelTimestamp(target)) return new Date(target.ms).getUTCSeconds();
      if (isCelDuration(target)) return Number(target.ns / 1_000_000_000n);
      throw new CelEvalError("getSeconds() requires timestamp or duration");
    case "getMilliseconds":
      if (isCelTimestamp(target)) return new Date(target.ms).getUTCMilliseconds();
      if (isCelDuration(target)) return Number(target.ns / 1_000_000n);
      throw new CelEvalError("getMilliseconds() requires timestamp or duration");
    case "contains":
      if (typeof target !== "string" || typeof arg0 !== "string") {
        throw new CelEvalError("contains() requires string target and string argument");
      }
      chargeWork(budget, Math.ceil((target.length + arg0.length) / 64));
      return target.includes(arg0);
    case "startsWith":
      if (typeof target !== "string" || typeof arg0 !== "string") {
        throw new CelEvalError("startsWith() requires string target and string argument");
      }
      chargeWork(budget, Math.ceil((target.length + arg0.length) / 64));
      return target.startsWith(arg0);
    case "endsWith":
      if (typeof target !== "string" || typeof arg0 !== "string") {
        throw new CelEvalError("endsWith() requires string target and string argument");
      }
      chargeWork(budget, Math.ceil((target.length + arg0.length) / 64));
      return target.endsWith(arg0);
    case "matches": {
      if (typeof target !== "string" || typeof arg0 !== "string") {
        throw new CelEvalError("matches() requires string target and regex string argument");
      }
      if (target.length > MAX_REGEX_SUBJECT_LENGTH) {
        throw new CelEvalError(
          `Regex subject exceeds maximum length (${MAX_REGEX_SUBJECT_LENGTH})`,
        );
      }
      const compiled = getCachedLinearRegex(arg0);
      budget.regexWork += compiled.states.length * (target.length + 1);
      if (budget.regexWork > MAX_CEL_REGEX_WORK) {
        throw new CelEvalError(
          `CEL evaluation exceeded regex work budget (${MAX_CEL_REGEX_WORK})`,
        );
      }
      return testLinearRegex(compiled, target);
    }
    case "size":
      if (typeof target === "string" || Array.isArray(target)) return target.length;
      if (isCelMap(target)) {
        const keys = Object.keys(target);
        chargeWork(budget, keys.length);
        return keys.length;
      }
      throw new CelEvalError("size() expects string, list, or map");
    default:
      throw new CelEvalError(`Unknown CEL method '${ast.method}'`);
  }
}

function evalCelAst(
  ast: CelAst,
  env: Record<string, CelValue>,
  budget: EvalBudget = { steps: 0, regexWork: 0 },
  depth = 0,
): CelValue {
  if (depth > MAX_CEL_AST_DEPTH) {
    throw new CelEvalError(`CEL evaluation exceeded maximum depth (${MAX_CEL_AST_DEPTH})`);
  }
  chargeWork(budget, 1);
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
      if (ast.items.length > MAX_CEL_COLLECTION_SIZE) {
        throw new CelEvalError(
          `CEL list literal length (${ast.items.length}) exceeds maximum (${MAX_CEL_COLLECTION_SIZE})`,
        );
      }
      return ast.items.map((item) => evalCelAst(item, env, budget, nextDepth));
    case "map": {
      if (ast.entries.length > MAX_CEL_COLLECTION_SIZE) {
        throw new CelEvalError(
          `CEL map literal size (${ast.entries.length}) exceeds maximum (${MAX_CEL_COLLECTION_SIZE})`,
        );
      }
      const out = Object.create(null) as Record<string, CelValue>;
      for (const e of ast.entries) {
        const k = requireMapKey(evalCelAst(e.key, env, budget, nextDepth), "Map literal");
        out[k] = evalCelAst(e.value, env, budget, nextDepth);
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
      return assertFiniteNumber(-v, "unary -");
    }
    case "ternary": {
      const cond = evalCelAst(ast.cond, env, budget, nextDepth);
      if (typeof cond !== "boolean") throw new CelEvalError("Ternary condition must be bool");
      return cond
        ? evalCelAst(ast.whenTrue, env, budget, nextDepth)
        : evalCelAst(ast.whenFalse, env, budget, nextDepth);
    }
    case "binary":
      return evalBinaryExpr(ast, env, budget, nextDepth);
    case "call":
      return evalCallExpr(ast, env, budget, nextDepth);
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
        const key = requireMapKey(idx, "Map index");
        if (!Object.hasOwn(target, key)) throw new CelEvalError(`Key '${key}' not found in map`);
        return target[key]!;
      }
      throw new CelEvalError("Cannot index non-list/non-map value");
    }
    case "method":
      return evalMethodExpr(ast, env, budget, nextDepth);
  }
}

/* -------------------------------------------------------------------------- */
/*  OpenFGA 1.1 Condition evaluation (named conditions + inline $expression)  */
/* -------------------------------------------------------------------------- */

const PARAM_TYPE_IDENT_RE = /^[a-zA-Z_][a-zA-Z0-9_]*$/;

export function parseConditionParamTypeString(
  raw: string,
  maxDepth: number = MAX_CEL_AST_DEPTH,
  depth = 0,
): ConditionParamType {
  if (depth > maxDepth) {
    throw new CelEvalError(`Parameter type nesting exceeds maximum depth (${maxDepth})`);
  }
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new CelEvalError(`Malformed parameter type '${raw}'`);
  }
  const lt = trimmed.indexOf("<");
  const gt = trimmed.lastIndexOf(">");
  if (lt === -1) {
    if (gt !== -1 || !PARAM_TYPE_IDENT_RE.test(trimmed)) {
      throw new CelEvalError(`Malformed parameter type '${raw}'`);
    }
    return { typeName: trimmed };
  }
  if (gt !== trimmed.length - 1 || gt <= lt) {
    throw new CelEvalError(`Malformed parameter type '${raw}'`);
  }
  const base = trimmed.slice(0, lt).trim();
  const inner = trimmed.slice(lt + 1, gt).trim();
  if (!PARAM_TYPE_IDENT_RE.test(base) || !inner) {
    throw new CelEvalError(`Malformed parameter type '${raw}'`);
  }
  return {
    typeName: base,
    genericTypes: [parseConditionParamTypeString(inner, maxDepth, depth + 1)],
  };
}

/* -------------------------------------------------------------------------- */
/*  Time windows (Lean O19): how long a condition keeps its outcome           */
/* -------------------------------------------------------------------------- */

type CelBinary = Extract<CelAst, { readonly kind: "binary" }>;

interface ClockComparison {
  readonly param: string;
  readonly side: "lhs" | "rhs";
}

interface ClockAnalysis {
  /** Timestamp parameters whose every use is an ordering against something that ignores them. */
  readonly params: ReadonlySet<string>;
  readonly comparisons: ReadonlyMap<CelAst, readonly ClockComparison[]>;
}

const ORDERING_OPS = new Set(["<", "<=", ">", ">="]);

const mentions = (ast: CelAst, name: string): boolean => {
  if (ast.kind === "ident") return ast.name === name;
  let found = false;
  forEachCelChild(ast, (child) => {
    found ||= mentions(child, name);
  });
  return found;
};

/** `name`, `name + e`, `e + name` or `name - e`, where `e` ignores `name`. */
const isShiftedClock = (ast: CelAst, name: string): boolean => {
  const isClock = (e: CelAst): boolean => e.kind === "ident" && e.name === name;
  if (isClock(ast)) return true;
  if (ast.kind !== "binary") return false;
  if (ast.op === "+" && isClock(ast.rhs)) return !mentions(ast.lhs, name);
  return (ast.op === "+" || ast.op === "-") && isClock(ast.lhs) && !mentions(ast.rhs, name);
};

const analyzeClockParams = (
  ast: CelAst,
  paramNames: readonly string[],
  paramTypes: readonly ConditionParamType[],
): ClockAnalysis => {
  const params = new Set<string>();
  const comparisons = new Map<CelAst, ClockComparison[]>();

  for (let i = 0; i < paramNames.length; i++) {
    const name = paramNames[i]!;
    if (paramTypes[i]!.typeName.toLowerCase() !== "timestamp") continue;
    const found: [CelBinary, ClockComparison][] = [];
    const supported = (node: CelAst): boolean => {
      if (!mentions(node, name)) return true;
      if (node.kind === "binary" && ORDERING_OPS.has(node.op)) {
        const inLhs = mentions(node.lhs, name);
        const inRhs = mentions(node.rhs, name);
        if (inLhs && inRhs) return false;
        if (!isShiftedClock(inLhs ? node.lhs : node.rhs, name)) return false;
        found.push([node, { param: name, side: inLhs ? "lhs" : "rhs" }]);
        return true;
      }
      if (node.kind === "binary" && (node.op === "&&" || node.op === "||")) {
        return supported(node.lhs) && supported(node.rhs);
      }
      if (node.kind === "unary" && node.op === "!") return supported(node.expr);
      if (node.kind === "ternary") {
        return supported(node.cond) && supported(node.whenTrue) && supported(node.whenFalse);
      }
      return false;
    };
    if (!supported(ast)) continue;
    params.add(name);
    for (const [node, comparison] of found) {
      const list = comparisons.get(node);
      if (list) list.push(comparison);
      else comparisons.set(node, [comparison]);
    }
  }
  return { params, comparisons };
};

const flipOrdering = (op: string): string =>
  op === "<" ? ">" : op === "<=" ? ">=" : op === ">" ? "<" : "<=";

/** First instant after `now` at which `now op deadline` changes (mirrors `TimeOp.until`). */
const orderingChangesAt = (op: string, now: bigint, deadline: bigint): bigint | undefined => {
  if (op === "<" || op === ">=") return now < deadline ? deadline : undefined;
  return now <= deadline ? deadline + 1n : undefined;
};

/**
 * Collects, per request timestamp parameter, the first later instant at which any condition
 * evaluated so far could change its outcome.
 */
export class ClockTracker {
  private readonly deadlines = new Map<string, bigint>();
  /** A condition failed, so its outcome may not depend on time in the way the analysis assumes. */
  failed = false;

  /** Exclusive end of the window for `param`, or `undefined` when no deadline was met. */
  until(param: string): bigint | undefined {
    return this.deadlines.get(param);
  }

  limit(param: string, at: bigint): void {
    const prev = this.deadlines.get(param);
    if (prev === undefined || at < prev) this.deadlines.set(param, at);
  }
}

class ClockTrace {
  /** Parameters taken from the request. A value persisted on the tuple does not move. */
  readonly fromRequest = new Set<string>();

  constructor(
    private readonly analysis: ClockAnalysis,
    private readonly tracker: ClockTracker,
  ) {}

  observe(ast: CelBinary, l: CelValue, r: CelValue, env: Readonly<Record<string, CelValue>>): void {
    const comparisons = this.analysis.comparisons.get(ast);
    if (comparisons === undefined) return;
    for (const { param, side } of comparisons) {
      if (!this.fromRequest.has(param)) continue;
      const clock = env[param];
      const shifted = side === "lhs" ? l : r;
      const other = side === "lhs" ? r : l;
      if (!isCelTimestamp(clock)) continue;
      const isTime = isCelTimestamp(shifted) && isCelTimestamp(other);
      const isSpan = isCelDuration(shifted) && isCelDuration(other);
      // Other operand types fail the comparison whatever the time is.
      if (!isTime && !isSpan) continue;
      const shiftedNs = (shifted as CelTimestamp | CelDuration).ns;
      const offset = shiftedNs - clock.ns;
      const op = side === "lhs" ? ast.op : flipOrdering(ast.op);
      const at = orderingChangesAt(op, clock.ns, (other as CelTimestamp | CelDuration).ns - offset);
      if (at !== undefined) this.tracker.limit(param, at);
      // Past this point the shifted operand leaves its range and the condition fails instead.
      this.tracker.limit(param, (isTime ? MAX_TIMESTAMP_NS : MAX_DURATION_NS) - offset + 1n);
    }
  }
}

/** Request timestamp as nanoseconds, or `undefined` when it is not a valid timestamp. */
export const parseClockNs = (raw: unknown): bigint | undefined => {
  try {
    return (
      coerceParamValue("clock", raw, { typeName: "timestamp" }, { steps: 0, regexWork: 0 }) as CelTimestamp
    ).ns;
  } catch {
    return undefined;
  }
};

/** Timestamp parameters of `condDef` that a cached verdict may cover with a window. */
export const getClockParams = (condDef: ConditionDef): ReadonlySet<string> => {
  try {
    return getClockAnalysis(getCompiledCondition(condDef)).params;
  } catch {
    return new Set();
  }
};

interface CompiledCondition {
  readonly paramNames: readonly string[];
  readonly paramTypes: readonly ConditionParamType[];
  readonly paramCacheKeys: readonly string[];
  readonly ast: CelAst;
  clock?: ClockAnalysis;
}

const getClockAnalysis = (compiled: CompiledCondition): ClockAnalysis =>
  (compiled.clock ??= analyzeClockParams(compiled.ast, compiled.paramNames, compiled.paramTypes));

const formatParamTypeKey = (pt: ConditionParamType): string => {
  const base = pt.typeName.toLowerCase();
  if (!pt.genericTypes || pt.genericTypes.length === 0) return base;
  return `${base}<${pt.genericTypes.map(formatParamTypeKey).join(",")}>`;
};

const compiledConditionCache = new WeakMap<ConditionDef, CompiledCondition>();

function getCompiledCondition(condDef: ConditionDef): CompiledCondition {
  let compiled = compiledConditionCache.get(condDef);
  if (!compiled) {
    const ast = parseCelCached(condDef.expression);
    validateStaticCel(ast);
    const entries = Object.entries(condDef.parameters);
    const paramNames: string[] = new Array(entries.length);
    const paramTypes: ConditionParamType[] = new Array(entries.length);
    const paramCacheKeys: string[] = new Array(entries.length);
    for (let i = 0; i < entries.length; i++) {
      const name = entries[i]![0];
      const pt = entries[i]![1];
      paramNames[i] = name;
      paramTypes[i] = pt;
      paramCacheKeys[i] = `${name}\0${formatParamTypeKey(pt)}`;
    }
    compiled = {
      paramNames,
      paramTypes,
      paramCacheKeys,
      ast,
    };
    compiledConditionCache.set(condDef, compiled);
  }
  return compiled;
}

interface CachedCoercedParam {
  readonly value: CelValue;
  readonly workCost: number;
}

function evalCompiledConditionDirect(
  condDef: ConditionDef,
  primaryContext: Readonly<Record<string, unknown>> | undefined,
  fallbackContext: Readonly<Record<string, unknown>> | undefined,
  onError: (msg: string) => void,
  fallbackCache?: Map<string, CachedCoercedParam>,
  clock?: ClockTracker,
): CondOutcome {
  try {
    const compiled = getCompiledCondition(condDef);
    const budget: EvalBudget = { steps: 0, regexWork: 0 };
    let trace: ClockTrace | undefined;
    if (clock !== undefined) {
      const analysis = getClockAnalysis(compiled);
      if (analysis.params.size > 0) {
        trace = new ClockTrace(analysis, clock);
        budget.clock = trace;
      }
    }
    const env = Object.create(null) as Record<string, CelValue>;
    const names = compiled.paramNames;
    const types = compiled.paramTypes;
    const cacheKeys = compiled.paramCacheKeys;
    for (let i = 0; i < names.length; i++) {
      const paramName = names[i]!;
      if (
        primaryContext !== undefined &&
        Object.hasOwn(primaryContext, paramName) &&
        primaryContext[paramName] !== undefined
      ) {
        env[paramName] = coerceParamValue(paramName, primaryContext[paramName], types[i]!, budget);
      } else if (
        fallbackContext !== undefined &&
        Object.hasOwn(fallbackContext, paramName) &&
        fallbackContext[paramName] !== undefined
      ) {
        if (trace !== undefined) trace.fromRequest.add(paramName);
        if (fallbackCache !== undefined) {
          const ck = cacheKeys[i]!;
          const cached = fallbackCache.get(ck);
          if (cached !== undefined) {
            chargeWork(budget, cached.workCost);
            env[paramName] = cached.value;
            continue;
          }
          const stepsBefore = budget.steps;
          const coerced = coerceParamValue(paramName, fallbackContext[paramName], types[i]!, budget);
          fallbackCache.set(ck, { value: coerced, workCost: budget.steps - stepsBefore });
          env[paramName] = coerced;
        } else {
          env[paramName] = coerceParamValue(paramName, fallbackContext[paramName], types[i]!, budget);
        }
      } else {
        onError(`Missing required parameter '${paramName}' for condition '${condDef.name}'`);
        return "error";
      }
    }
    const result = evalCelAst(compiled.ast, env, budget, 0);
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
    validateStaticCel(ast);
  } catch (err) {
    return { outcome: "error", message: err instanceof Error ? err.message : String(err) };
  }

  const rawParams = tupleContext?.parameters;
  const parameters = Object.create(null) as Record<string, ConditionParamType>;
  if (rawParams !== undefined) {
    if (typeof rawParams !== "object" || rawParams === null || Array.isArray(rawParams)) {
      return {
        outcome: "error",
        message: "Inline $expression 'parameters' must be an object mapping parameter names to type strings",
      };
    }
    for (const [k, v] of Object.entries(rawParams as Record<string, unknown>)) {
      if (typeof v !== "string") {
        return { outcome: "error", message: `Inline $expression parameter '${k}' type must be string` };
      }
      try {
        parameters[k] = parseConditionParamTypeString(v);
      } catch (err) {
        return { outcome: "error", message: err instanceof Error ? err.message : String(err) };
      }
    }
  } else {
    const free = new Set<string>();
    collectFreeIdentifiers(ast, new Set(), free);
    for (const ident of free) {
      parameters[ident] = { typeName: "string" };
    }
  }

  // Only inspect declared parameter keys from persisted tuple context (excluding reserved keys);
  // requestContext is passed directly as fallback without copying unrelated request keys.
  let tupleConstants: Record<string, unknown> | undefined;
  if (tupleContext) {
    for (const paramName of Object.keys(parameters)) {
      if (
        paramName !== "expression" &&
        paramName !== "parameters" &&
        Object.hasOwn(tupleContext, paramName) &&
        tupleContext[paramName] !== undefined
      ) {
        tupleConstants ??= Object.create(null) as Record<string, unknown>;
        tupleConstants[paramName] = tupleContext[paramName];
      }
    }
  }

  return evaluateConditionExpression(
    { name: "$expression", parameters, expression: expr },
    tupleConstants,
    requestContext,
  );
}

export const alwaysSatisfiedCondEval: CondEval = () => "satisfied";

export function createConditionEvaluator(
  model: AuthModel,
  requestContext?: Readonly<Record<string, unknown>>,
  clock?: ClockTracker,
): { readonly evalCond: CondEval; readonly getLastError: () => string | undefined } {
  let lastError: string | undefined;
  let evalCount = 0;
  let fallbackCache: Map<string, CachedCoercedParam> | undefined;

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

    const condDef =
      model.conditions && Object.hasOwn(model.conditions, cond.name)
        ? model.conditions[cond.name]
        : undefined;
    if (!condDef) {
      lastError ??= `Condition '${cond.name}' is not defined in authorization model`;
      return "error";
    }

    evalCount++;
    if (evalCount === 2 && requestContext !== undefined) {
      fallbackCache = new Map();
    }
    const outcome = evalCompiledConditionDirect(
      condDef,
      cond.context,
      requestContext,
      (msg) => {
        lastError ??= msg;
      },
      fallbackCache,
      clock,
    );
    if (clock !== undefined && outcome === "error") clock.failed = true;
    return outcome;
  };

  return {
    evalCond,
    getLastError: () => lastError,
  };
}
