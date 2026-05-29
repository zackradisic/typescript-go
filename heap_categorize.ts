#!/usr/bin/env bun
/**
 * heap_categorize.ts — Categorize every entry in a Go pprof heap profile.
 *
 * Reads `go tool pprof -text` output for a profile, parses every flat
 * allocation line, and classifies it using a shape→type mapping produced
 * by build_shape_mapping.ts. Every entry is attributed somewhere — either
 * to a named arena bucket (when the line is a slices.Grow/Arena/LinkStore
 * stencil), to a package-level bucket (e.g. "checker", "binder"), or to
 * "unclassified" if the line genuinely escapes both heuristics.
 *
 * USAGE:
 *   heap_categorize.ts <profile.pb.gz> [mapping.json]
 *
 * If no mapping is given, the analyzer builds one in-memory by invoking
 * build_shape_mapping.ts on the same profile.
 */

import { dirname, join, resolve } from "node:path";

interface Mapping {
  hashes: Record<string, string>;
  structs: Record<string, string>;
}

const profile = Bun.argv[2];
const mappingPath = Bun.argv[3];
if (!profile) {
  console.error(`usage: ${Bun.argv[1]} <profile.pb.gz> [mapping.json]`);
  process.exit(1);
}

const here = dirname(resolve(Bun.argv[1]));

// ── Load (or build) the shape→type mapping ─────────────────────────────────
let mapping: Mapping;
if (mappingPath) {
  mapping = JSON.parse(await Bun.file(mappingPath).text()) as Mapping;
} else {
  const builder = join(here, "build_shape_mapping.ts");
  const proc = Bun.spawnSync({
    cmd: ["bun", builder, profile],
    stderr: "ignore",
  });
  if (proc.exitCode !== 0) {
    console.error("mapping builder failed");
    process.exit(1);
  }
  mapping = JSON.parse(new TextDecoder().decode(proc.stdout)) as Mapping;
}
const hashMap = mapping.hashes;
const structMap = mapping.structs;

// ── Pull the full flat alloc list from pprof -text ─────────────────────────
const textProc = Bun.spawnSync({
  cmd: [
    "go",
    "tool",
    "pprof",
    "-text",
    "-inuse_space",
    "-unit",
    "B",
    "-nodecount",
    "10000",
    "-cum=false",
    profile,
  ],
  stderr: "ignore",
});
const text = new TextDecoder().decode(textProc.stdout);

// pprof text rows: <flat>B <flat%> <sum%> <cum>B <cum%> <func...>
const ROW_RE = /^\s*(\d+)B\s+\S+\s+\S+\s+\d+B\s+\S+\s+(.*)$/;
type Row = { flat: number; func: string };
const rows: Row[] = [];
for (const line of text.split("\n")) {
  const m = ROW_RE.exec(line);
  if (m) rows.push({ flat: Number(m[1]), func: m[2].trim() });
}

// ── Classifiers ────────────────────────────────────────────────────────────
const GROW_RE = /slices\.Grow\[(.+)\]\s*(?:\(inline\))?$/;
const ARENA_RE = /core\.\(\*Arena\[(.+?)\]\)\.(\w+)/;
const LINKSTORE_RE = /core\.\(\*LinkStore\[(.+?)\]\)\.(\w+)/;
const PACKAGE_RE = /github\.com\/microsoft\/typescript-go\/internal\/(\w+)\./;

function resolveShape(valueRepr: string): string | undefined {
  const v = valueRepr.replace(/^go\.shape\./, "").trim();
  if (/^[0-9a-f]{40,}$/.test(v)) return hashMap[v];
  return structMap[v];
}

function valueFromGrow(func: string): string | null {
  const m = GROW_RE.exec(func);
  if (!m) return null;
  const parts = m[1].split(",go.shape.");
  if (parts.length < 2) return null;
  return "go.shape." + parts[parts.length - 1].trim();
}

function valueFromArena(func: string): string | null {
  const m = ARENA_RE.exec(func);
  if (!m) return null;
  return "go.shape." + m[1].replace(/^go\.shape\./, "").trim();
}

function valueFromLinkstore(func: string): string | null {
  const m = LINKSTORE_RE.exec(func);
  if (!m) return null;
  const parts = m[1].split(",go.shape.");
  if (parts.length < 2) return null;
  return "go.shape." + parts[parts.length - 1].trim();
}

function packageFor(func: string): string | null {
  const m = PACKAGE_RE.exec(func);
  return m ? m[1] : null;
}

interface Classification {
  bucket: string;
  detail: string;
}

function classify(func: string): Classification {
  if (
    func.includes("runtime/pprof") ||
    func.includes("compress/flate") ||
    func.startsWith("runtime/pprof.")
  ) {
    return { bucket: "pprof writer self-overhead", detail: func };
  }
  if (func === "runtime.mallocgc") {
    return { bucket: "pprof writer self-overhead", detail: func };
  }

  // Arena allocations via slices.Grow
  if (func.includes("slices.Grow[")) {
    const val = valueFromGrow(func);
    if (val) {
      const t = resolveShape(val);
      if (t) {
        const fam = t.startsWith("LinkStore[") ? "link" : "arena";
        return { bucket: `${fam}: ${t}`, detail: `slices.Grow → ${t}` };
      }
      return { bucket: "arena: <unresolved>", detail: func.slice(0, 120) };
    }
  }

  if (func.includes("core.(*Arena[")) {
    const val = valueFromArena(func);
    if (val) {
      const t = resolveShape(val);
      if (t) {
        const am = ARENA_RE.exec(func)!;
        const fam = t.startsWith("LinkStore[") ? "link" : "arena";
        return { bucket: `${fam}: ${t}`, detail: `Arena[${t}].${am[2]}` };
      }
    }
    return { bucket: "arena: <unresolved>", detail: func.slice(0, 120) };
  }

  if (func.includes("core.(*LinkStore[")) {
    const val = valueFromLinkstore(func);
    if (val) {
      const t = resolveShape(val);
      if (t) {
        const lm = LINKSTORE_RE.exec(func)!;
        return { bucket: `link: ${t}`, detail: `LinkStore.${lm[2]} → ${t}` };
      }
    }
    return { bucket: "link: <unresolved>", detail: func.slice(0, 120) };
  }

  const pkg = packageFor(func);
  if (pkg) {
    const m2 = /\.\(\*(\w+)\)\.(\w+)/.exec(func);
    const leaf = m2
      ? `${m2[1]}.${m2[2]}`
      : (/\.(\w+)$/.exec(func)?.[1] ?? func);
    return { bucket: `pkg: ${pkg}`, detail: `${pkg}.${leaf}` };
  }

  if (func.startsWith("runtime.") || func.startsWith("internal/")) {
    return { bucket: "Go runtime", detail: func.slice(0, 80) };
  }
  if (
    func.startsWith("os.") ||
    func.startsWith("io.") ||
    func.startsWith("syscall.")
  ) {
    return { bucket: "OS / syscall", detail: func.slice(0, 80) };
  }
  if (func.startsWith("sync.") || func.startsWith("internal/sync")) {
    return { bucket: "sync primitives", detail: func.slice(0, 80) };
  }
  if (func.startsWith("regexp")) {
    return { bucket: "regexp", detail: func.slice(0, 80) };
  }
  if (func.startsWith("github.com/")) {
    return { bucket: "third-party", detail: func.slice(0, 80) };
  }

  return { bucket: "unclassified", detail: func.slice(0, 120) };
}

// ── Aggregate ──────────────────────────────────────────────────────────────
const buckets = new Map<string, number>();
const details = new Map<string, number>();
function detailKey(bucket: string, detail: string) {
  return `${bucket}\x1f${detail}`;
}

for (const row of rows) {
  const c = classify(row.func);
  buckets.set(c.bucket, (buckets.get(c.bucket) ?? 0) + row.flat);
  const dk = detailKey(c.bucket, c.detail);
  details.set(dk, (details.get(dk) ?? 0) + row.flat);
}

const total = [...buckets.values()].reduce((a, b) => a + b, 0);
const pprofOverhead = buckets.get("pprof writer self-overhead") ?? 0;
buckets.delete("pprof writer self-overhead");
const realTotal = [...buckets.values()].reduce((a, b) => a + b, 0);

const mb = (b: number) => b / (1024 * 1024);

function family(bucket: string): string {
  if (bucket.startsWith("arena: ast.")) return "AST arenas (parser-allocated)";
  if (bucket.startsWith("arena: checker.")) return "Checker arenas";
  if (bucket.startsWith("arena:")) return "Other arenas";
  if (bucket.startsWith("link:"))
    return "LinkStore (per-node/per-symbol caches)";
  if (bucket.startsWith("pkg: checker"))
    return "Checker (type/signature computation)";
  if (bucket.startsWith("pkg: binder")) return "Binder (symbol/flow declarations)";
  if (bucket.startsWith("pkg: parser")) return "Parser (intern maps, etc.)";
  if (bucket.startsWith("pkg: ast")) return "AST utilities";
  if (bucket.startsWith("pkg: compiler") || bucket.startsWith("pkg: module"))
    return "Compiler / module resolution";
  if (bucket === "OS / syscall") return "OS / syscall / file I/O";
  if (bucket === "Go runtime" || bucket === "sync primitives") return "Go runtime";
  if (bucket === "regexp") return "regexp";
  if (bucket === "unclassified") return "** unclassified **";
  return bucket;
}

const familyTotals = new Map<string, number>();
for (const [b, v] of buckets) {
  const fam = family(b);
  familyTotals.set(fam, (familyTotals.get(fam) ?? 0) + v);
}

console.log(`Profile: ${profile}`);
console.log(
  `Total live heap:                  ${mb(total + pprofOverhead).toFixed(1).padStart(8)} MB`,
);
console.log(
  `  pprof writer self-overhead:     ${mb(pprofOverhead).toFixed(1).padStart(8)} MB`,
);
console.log(
  `  real live data:                 ${mb(realTotal).toFixed(1).padStart(8)} MB`,
);
console.log();

console.log("┌──────────────────────────────────────────────────────────────────┐");
console.log("│ Rolled-up families                                               │");
console.log("└──────────────────────────────────────────────────────────────────┘");
console.log(`${"MB".padStart(8)}  ${"pct".padStart(6)}   Family`);
console.log("─".repeat(78));
const sortedFams = [...familyTotals.entries()].sort((a, b) => b[1] - a[1]);
for (const [fam, v] of sortedFams) {
  const pct = ((100 * v) / realTotal).toFixed(1).padStart(5);
  console.log(`${mb(v).toFixed(2).padStart(8)}  ${pct}%   ${fam}`);
}
console.log();

console.log("┌──────────────────────────────────────────────────────────────────┐");
console.log("│ Buckets (sorted by size)                                         │");
console.log("└──────────────────────────────────────────────────────────────────┘");
console.log(`${"MB".padStart(8)}  ${"pct".padStart(6)}   Bucket`);
console.log("─".repeat(78));
for (const [b, v] of [...buckets.entries()].sort((a, b) => b[1] - a[1])) {
  const pct = ((100 * v) / realTotal).toFixed(1).padStart(5);
  console.log(`${mb(v).toFixed(2).padStart(8)}  ${pct}%   ${b}`);
}
console.log();

console.log("┌──────────────────────────────────────────────────────────────────┐");
console.log("│ Top 40 per-callsite                                              │");
console.log("└──────────────────────────────────────────────────────────────────┘");
console.log(
  `${"Bytes".padStart(14)}  ${"MB".padStart(8)}   ${"bucket".padEnd(32)}  detail`,
);
console.log("─".repeat(130));
const sortedDetails = [...details.entries()].sort((a, b) => b[1] - a[1]).slice(0, 40);
for (const [key, v] of sortedDetails) {
  const [bucket, detail] = key.split("\x1f");
  console.log(
    `${v.toLocaleString().padStart(14)}  ${mb(v).toFixed(2).padStart(8)}   ` +
      `${bucket.slice(0, 32).padEnd(32)}  ${detail.slice(0, 70)}`,
  );
}

const unclassifiedTotal = [...details.entries()]
  .filter(([k]) => k.startsWith("unclassified\x1f"))
  .reduce((a, [, v]) => a + v, 0);
if (unclassifiedTotal > 0) {
  console.log();
  console.log(`⚠  ${mb(unclassifiedTotal).toFixed(1)} MB unclassified — printing all:`);
  for (const [key, v] of [...details.entries()].sort((a, b) => b[1] - a[1])) {
    const [bucket, detail] = key.split("\x1f");
    if (bucket === "unclassified") {
      console.log(`    ${v.toLocaleString().padStart(10)}B  ${detail}`);
    }
  }
}
