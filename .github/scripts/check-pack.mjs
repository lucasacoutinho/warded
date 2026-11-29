import { readFileSync } from "node:fs";

const pkg = JSON.parse(readFileSync("package.json", "utf8"));
const required = new Set(["package.json", "README.md", "LICENSE"]);

for (const entry of Object.values(pkg.exports ?? {})) {
  if (typeof entry === "string") {
    required.add(entry.replace(/^\.\//, ""));
    continue;
  }
  for (const target of Object.values(entry ?? {})) {
    if (typeof target === "string") {
      required.add(target.replace(/^\.\//, ""));
    }
  }
}

for (const binPath of Object.values(pkg.bin ?? {})) {
  if (typeof binPath === "string") {
    required.add(binPath.replace(/^\.\//, ""));
  }
}

const forbidden = ["src/", "test/", "lean/", "fixtures/", "examples/", "scripts/", ".github/"];
const [pack] = JSON.parse(readFileSync(0, "utf8"));
const paths = pack.files.map((file) => file.path);

const problems = [
  ...[...required].filter((path) => !paths.includes(path)).map((path) => `missing ${path}`),
  ...paths
    .filter((path) => forbidden.some((prefix) => path.startsWith(prefix)))
    .map((path) => `unexpected ${path}`),
];

if (!paths.some((path) => path.startsWith("drizzle/") && path.endsWith(".sql"))) {
  problems.push("missing drizzle/*.sql migration files");
}

if (problems.length > 0) {
  console.error(`${pack.name}@${pack.version}: tarball check failed`);
  for (const problem of problems) {
    console.error(`  ${problem}`);
  }
  process.exit(1);
}

console.log(`${pack.name}@${pack.version}: tarball ok (${paths.length} files, ${pack.size} bytes packed)`);
