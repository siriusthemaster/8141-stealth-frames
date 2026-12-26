import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { resolve, dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(__dirname, "../..");

function walkFiles(dir: string, exts: string[]): string[] {
  const results: string[] = [];
  for (const entry of readdirSync(dir)) {
    if (entry === "lib" || entry === "out" || entry === "cache" || entry === "node_modules" || entry === ".git") {
      continue;
    }
    const full = join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) {
      results.push(...walkFiles(full, exts));
    } else if (exts.some((ext) => entry.endsWith(ext))) {
      results.push(full);
    }
  }
  return results;
}

test("llms.txt exists, has required sections, and all referenced paths exist", () => {
  const llmsPath = resolve(repoRoot, "llms.txt");
  assert.ok(existsSync(llmsPath), "llms.txt must exist at repository root");
  const content = readFileSync(llmsPath, "utf8");

  assert.match(content, /^# 8141-stealth-frames/m);
  assert.match(content, /## Contracts/m);
  assert.match(content, /## TypeScript SDK/m);
  assert.match(content, /## Tests and Benchmarks/m);
  assert.match(content, /## Scope and Limitations/m);

  // Every backticked relative path containing a slash must exist on disk
  const matches = [...content.matchAll(/`([a-zA-Z0-9_.-]+\/[a-zA-Z0-9_./-]+)`/g)];
  assert.ok(matches.length >= 10, "llms.txt should index at least 10 repo files");
  for (const m of matches) {
    const rel = m[1];
    assert.ok(existsSync(resolve(repoRoot, rel)), `llms.txt references missing path: ${rel}`);
  }
});

test("strict EF and protocol hygiene across all docs, Solidity, and TypeScript files", () => {
  const files = walkFiles(repoRoot, [".sol", ".ts", ".md", ".txt", ".sh", ".json"]);
  const forbidden = [
    /\$eph\b/i,
    /ephemeral\.money/i,
    /eph\.money/i,
    /\bephemeral\b/i,
    /\bkol\b/i,
    /\binfluencer\b/i,
    /\brailgun\b/i,
    /\baudited\b/i,
    /[\u2013\u2014]/, // en-dash or em-dash
  ];

  // Allow variable name "ephemeralEntropy" in code/vectors only if matched strictly as camelCase identifier,
  // wait: to keep zero ambiguity we should check exact word boundaries and avoid even standalone "ephemeral".
  for (const file of files) {
    if (file.endsWith("llms-txt.test.ts")) continue;
    const text = readFileSync(file, "utf8");
    for (const rx of forbidden) {
      assert.equal(rx.test(text), false, `Hygiene violation (${rx}) in ${file}`);
    }
  }
});

test("README.md includes the 4-step copyable #build quickstart", () => {
  const readmePath = resolve(repoRoot, "README.md");
  assert.ok(existsSync(readmePath), "README.md must exist at repository root");
  const readme = readFileSync(readmePath, "utf8");
  assert.match(readme, /^## #build$/m, "README.md must contain a ## #build section");
  assert.match(readme, /# 1\./, "README.md #build section must include step 1");
  assert.match(readme, /# 2\./, "README.md #build section must include step 2");
  assert.match(readme, /# 3\./, "README.md #build section must include step 3");
  assert.match(readme, /# 4\./, "README.md #build section must include step 4");
});
