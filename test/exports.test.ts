import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, resolve } from "node:path";
import { build } from "rolldown";
import { describe, expect, test } from "vitest";

const repoRoot = resolve(import.meta.dirname, "..");

const EFFECT_IMPORT_RE = /(?:from|import\s*\(|require\s*\()\s*["'](?:effect(?:\/[^"']*)?|@effect\/[^"']*|drizzle-orm\/[^"']*\/effect(?:\/[^"']*)?)["']/g;

function walkFiles(dir: string, ext: string): string[] {
  const out: string[] = [];
  if (!existsSync(dir)) return out;
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) {
      out.push(...walkFiles(full, ext));
    } else if (full.endsWith(ext)) {
      out.push(full);
    }
  }
  return out;
}

const isEffectPath = (relPath: string): boolean =>
  relPath.startsWith("effect/") ||
  relPath.endsWith("/effect.ts") ||
  relPath.endsWith("/effect.js");

describe("Package subpath exports and zero-Effect core isolation", () => {
  test("bundling the Postgres entry never parses PGlite, even before tree shaking", async () => {
    const pgliteFiles: string[] = [];
    await build({
      cwd: repoRoot,
      input: existsSync(join(repoRoot, "dist"))
        ? "@lucasacoutinho/warded/pg"
        : join(repoRoot, "src/pg/index.ts"),
      platform: "node",
      write: false,
      plugins: [{
        name: "record-pglite-modules",
        moduleParsed({ id }) {
          if (id.replaceAll("\\", "/").includes("/@electric-sql/pglite/")) pgliteFiles.push(id);
        },
      }],
    });
    expect(pgliteFiles).toEqual([]);
  });

  test("all non-/effect source modules have zero imports of effect or Effect adapters", () => {
    const srcRoot = join(repoRoot, "src");
    const srcFiles = walkFiles(srcRoot, ".ts");
    expect(srcFiles.length).toBeGreaterThan(15);

    const violations: string[] = [];
    for (const file of srcFiles) {
      const rel = relative(srcRoot, file);
      if (isEffectPath(rel)) continue;
      const content = readFileSync(file, "utf8");
      const matches = content.match(EFFECT_IMPORT_RE);
      if (matches && matches.length > 0) {
        violations.push(`${rel}: ${matches.join(", ")}`);
      }
    }
    expect(violations).toEqual([]);
  });

  test("package.json declares zero hard runtime dependencies and clean subpath exports", () => {
    const pkg = JSON.parse(readFileSync(join(repoRoot, "package.json"), "utf8")) as {
      name: string;
      dependencies: Record<string, string>;
      peerDependencies: Record<string, string>;
      peerDependenciesMeta: Record<string, { optional?: boolean }>;
      exports: Record<string, { types: string; import: string; default: string }>;
      bin: Record<string, string>;
    };

    expect(pkg.name).toBe("@lucasacoutinho/warded");
    expect(Object.keys(pkg.dependencies)).toEqual([]);
    for (const peer of Object.keys(pkg.peerDependencies)) {
      expect(pkg.peerDependenciesMeta[peer]?.optional).toBe(true);
    }

    const expectedSubpaths = [
      ".",
      "./effect",
      "./pg",
      "./pg/pglite",
      "./pg/schema",
      "./pg/effect",
      "./http",
      "./http/effect",
      "./better-auth",
      "./better-auth/client",
      "./better-auth/effect",
      "./mcp",
      "./mcp/effect",
      "./cli",
    ];
    expect(Object.keys(pkg.exports)).toEqual(expectedSubpaths);
    expect(pkg.bin.warded).toBe("./dist/cli/bin.js");

    // When `dist/` is built, verify every exported artifact exists and non-/effect JS has zero `effect` imports
    const distRoot = join(repoRoot, "dist");
    if (existsSync(distRoot)) {
      for (const [, target] of Object.entries(pkg.exports)) {
        expect(existsSync(join(repoRoot, target.types))).toBe(true);
        expect(existsSync(join(repoRoot, target.default))).toBe(true);
      }
      expect(existsSync(join(repoRoot, pkg.bin.warded!))).toBe(true);

      const distJsFiles = walkFiles(distRoot, ".js");
      const distViolations: string[] = [];
      for (const file of distJsFiles) {
        const rel = relative(distRoot, file);
        if (isEffectPath(rel)) continue;
        const content = readFileSync(file, "utf8");
        const matches = content.match(EFFECT_IMPORT_RE);
        if (matches && matches.length > 0) {
          distViolations.push(`${rel}: ${matches.join(", ")}`);
        }
      }
      expect(distViolations).toEqual([]);
    }
  });
});
