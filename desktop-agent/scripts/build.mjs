import { mkdirSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { stripTypeScriptTypes } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const agentRoot = path.resolve(__dirname, "..");
const srcDir = path.join(agentRoot, "src");
const distDir = path.join(agentRoot, "dist");

function collectTsFiles(dir) {
  const results = [];
  for (const entry of readdirSync(dir)) {
    const full = path.join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) {
      results.push(...collectTsFiles(full));
    } else if (entry.endsWith(".ts") && !entry.endsWith(".test.ts") && !entry.endsWith(".d.ts")) {
      results.push(full);
    }
  }
  return results;
}

rmSync(distDir, { recursive: true, force: true });
const tsFiles = collectTsFiles(srcDir);

for (const tsFile of tsFiles) {
  const rel = path.relative(srcDir, tsFile);
  const outJs = path.join(distDir, rel.replace(/\.ts$/, ".js"));
  mkdirSync(path.dirname(outJs), { recursive: true });

  const rawTs = readFileSync(tsFile, "utf8");
  const stripped = stripTypeScriptTypes(rawTs, { mode: "strip" });
  const compiledJs = stripped.replace(
    /(from\s+["'])(\.\.?\/[^"']+?)\.ts(["'])/g,
    "$1$2.js$3"
  );
  writeFileSync(outJs, compiledJs, "utf8");
}

console.log(`[SentinelX desktop-agent] Built ${tsFiles.length} TypeScript modules -> dist/`);
