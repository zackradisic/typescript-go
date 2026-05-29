#!/usr/bin/env bun
/**
 * build_shape_mapping.ts — Auto-discover generic-stencil → concrete-type
 * mapping from a Go pprof heap profile by walking sample stack traces.
 *
 * WHY: Go's generics compiler stencils similar types together and emits
 * SHA-256 shape hashes for symbols whose textual form is too long. The
 * hashes are not in any symbol table — but the stack frame immediately
 * below a `slices.Grow[hash]` or `Arena[hash].New` is almost always a
 * non-generic factory method whose name reveals the concrete type
 * (e.g. `(*NodeFactory).NewIdentifier`).
 *
 * HOW: For each sample, find each generic-stencil frame and walk down
 * the call stack until we hit a non-generic frame. Extract the type from
 * that frame's method name (factory pattern) or from its visible generic
 * parameters (e.g. LinkStore[*ast.Symbol, struct {...}]). Aggregate across
 * all samples and pick the most common attribution per shape.
 *
 * USAGE:
 *   build_shape_mapping.ts <profile.pb.gz>  >  mapping.json
 *
 * Output is JSON with two top-level keys:
 *   "hashes":  {hex_hash: "type name", ...}
 *   "structs": {struct_text: "type name", ...}
 */

interface Mapping {
  hashes: Record<string, string>;
  structs: Record<string, string>;
}
export type { Mapping };

const profile = Bun.argv[2];
if (!profile) {
  console.error(`usage: ${Bun.argv[1]} <profile.pb.gz>`);
  process.exit(1);
}

// ── pprof -traces emits one block per sample, separated by --------+-------- ──
// Stream output line-by-line: profiles can produce GBs of text (MemProfileRate=1
// generates ~6 KB per allocation site) which exceeds JS string size limits.
const tracesProc = Bun.spawn({
  cmd: ["go", "tool", "pprof", "-traces", "-inuse_space", profile],
  stdout: "pipe",
  stderr: "ignore",
});

async function* tracesStream(): AsyncGenerator<string[]> {
  const reader = tracesProc.stdout.getReader();
  const decoder = new TextDecoder();
  let buf = "";
  let current: string[] = [];
  const sepRe = /^-+\+-+$/;
  function flush() {
    if (current.length > 0) {
      const out = current;
      current = [];
      return out;
    }
    return null;
  }
  while (true) {
    const { value, done } = await reader.read();
    if (done) {
      buf += "";
      // Process any remaining lines
      if (buf.length > 0) {
        for (const line of buf.split("\n")) {
          const t = line.trim();
          if (sepRe.test(t)) {
            const block = flush();
            if (block) yield block;
          } else if (t.length > 0) {
            current.push(t);
          }
        }
      }
      const block = flush();
      if (block) yield block;
      return;
    }
    buf += decoder.decode(value, { stream: true });
    let nl: number;
    while ((nl = buf.indexOf("\n")) !== -1) {
      const line = buf.slice(0, nl);
      buf = buf.slice(nl + 1);
      const t = line.trim();
      if (sepRe.test(t)) {
        const block = flush();
        if (block) yield block;
      } else if (t.length > 0) {
        current.push(t);
      }
    }
  }
}

// Extract the *value* shape from a slices.Grow frame.
// The arg to slices.Grow is `S ~[]E, E any` so the printed form is
// `slices.Grow[go.shape.[]go.shape.X, go.shape.X]` (or with `X` as a struct).
const GROW_RE = /slices\.Grow\[(.+)\]\s*(?:\(inline\))?$/;

type GrowResult = { kind: "hash" | "struct"; id: string } | null;

function parseGrow(frame: string): GrowResult {
  const m = GROW_RE.exec(frame);
  if (!m) return null;
  const inner = m[1];
  // The element type is the last comma-separated go.shape. payload.
  // We split on `,go.shape.` because struct{...} bodies don't contain
  // the literal sequence `,go.shape.`.
  const parts = inner.split(",go.shape.");
  if (parts.length < 2) return null;
  const val = parts[parts.length - 1].trim();
  const hMatch = /^[0-9a-f]{40,}/.exec(val);
  if (hMatch) return { kind: "hash", id: hMatch[0] };
  return { kind: "struct", id: val };
}

// Parse generic args out of a frame like `(*LinkStore[K, V]).Get` or
// `(*Arena[T]).New`. Returns class name and arg strings (with null for
// hashed/opaque args).
function parseGenericParams(
  frame: string,
): { className: string; args: (string | null)[] } | null {
  const m = /\.\(\*(\w+)\[(.+?)\]\)\./.exec(frame);
  if (!m) return null;
  const className = m[1];
  const raw = m[2];

  // Split args by `,go.shape.` and re-add the prefix (the leading arg
  // also begins with `go.shape.` but lacks the comma).
  const argsRaw = ("go.shape." + raw).split(", go.shape.");
  let normalized: string[];
  if (argsRaw.length === 1) {
    const split = raw.split(",go.shape.");
    normalized = split.map((a, i) => (i === 0 ? a : "go.shape." + a));
  } else {
    normalized = argsRaw;
  }
  const args: (string | null)[] = normalized.map((a) => {
    const cleaned = a.replace(/^go\.shape\./, "").trim();
    if (/^[0-9a-f]{40,}$/.test(cleaned)) return null;
    return humanizeShape(cleaned);
  });
  return { className, args };
}

function humanizeShape(s: string): string {
  let t = s.trim().replace(/]+$/, "");
  t = t.replace(/github\.com\/microsoft\/typescript-go\/internal\//g, "");
  t = t.replace(/\s+/g, " ");
  return t;
}

// Factory-method pattern: package.(*Class).newName / NewName / createName.
const FACTORY_RE =
  /github\.com\/microsoft\/typescript-go\/internal\/(\w+)\.\(\*(\w+)\)\.(New|new|create)(\w+)/;

// Mapping from (package, factory method suffix) → concrete type for cases
// where the suffix doesn't match the type 1:1.
const SUFFIX_TO_TYPE: Record<string, string> = {
  "binder:Symbol": "ast.Symbol",
  "binder:FlowNode": "ast.FlowNode",
  "binder:FlowNodeEx": "ast.FlowNode",
  "binder:FlowList": "ast.FlowList",
  "checker:Symbol": "ast.Symbol",
  "checker:SymbolEx": "ast.Symbol",
};

function classifyFactoryFrame(frame: string): string | null {
  const m = FACTORY_RE.exec(frame);
  if (!m) return null;
  const pkg = m[1];
  const cls = m[2];
  const suffix = m[4];
  const override = SUFFIX_TO_TYPE[`${pkg}:${suffix}`];
  if (override) return override;
  if (pkg === "ast" && cls === "NodeFactory") return `ast.${suffix}`;
  if (pkg === "binder" && cls === "Binder") return `ast.${suffix}`;
  if (pkg === "checker" && cls === "Checker") return `checker.${suffix}`;
  return `${pkg}.${suffix}`;
}

/**
 * Classify a partly-typed generic frame. We treat LinkStore.* as terminal:
 * a slices.Grow whose walk reaches LinkStore.Get is allocating a link-value
 * struct that lives inside a LinkStore map — NOT the type returned by any
 * factory further up the stack. The factory above is just the caller that
 * triggered link materialization.
 *
 * Arena[T] is NOT classified here — Arena[T].New is the inline wrapper
 * around the slices.Grow we already saw, so T duplicates the shape we're
 * trying to resolve.
 */
function classifyGenericFrame(frame: string): string | null {
  const params = parseGenericParams(frame);
  if (!params) return null;
  if (params.className === "LinkStore") {
    const k = params.args[0];
    const v = params.args[1];
    if (k && v) return `LinkStore[${k}, ${v}]`;
    if (k) return `LinkStore[${k}, <hashed>]`;
    if (v) return `LinkStore[<hashed>, ${v}]`;
    return "LinkStore[<hashed>, <hashed>]";
  }
  return null;
}

function isPlumbingFrame(frame: string): boolean {
  return (
    /core\.\(\*Arena\[/.test(frame) ||
    /slices\.Grow\[/.test(frame) ||
    /core\.\(\*Arena\[[^\]]+\]\)\.NewSlice/.test(frame)
  );
}

// ── Walk every trace, attribute every generic-stencil hash/struct ──────────
const hashAttrib = new Map<string, Map<string, number>>();
const structAttrib = new Map<string, Map<string, number>>();

function bump(
  store: Map<string, Map<string, number>>,
  shapeId: string,
  type: string,
) {
  let inner = store.get(shapeId);
  if (!inner) {
    inner = new Map();
    store.set(shapeId, inner);
  }
  inner.set(type, (inner.get(type) ?? 0) + 1);
}

let sampleCount = 0;
for await (const lines of tracesStream()) {
  sampleCount++;
  if (lines.length === 0) continue;
  // Strip leading "<bytes>" column on the first frame.
  const m = /^\d+\s+(.+)$/.exec(lines[0]);
  if (m) lines[0] = m[1];

  for (let i = 0; i < lines.length; i++) {
    const grow = parseGrow(lines[i]);
    if (!grow) continue;
    const store = grow.kind === "hash" ? hashAttrib : structAttrib;
    // Walk callers looking for a factory or a partly-typed generic frame.
    for (let j = i + 1; j < lines.length; j++) {
      const target = lines[j];
      if (isPlumbingFrame(target)) continue;
      const t = classifyFactoryFrame(target) ?? classifyGenericFrame(target);
      if (t) {
        bump(store, grow.id, t);
        break;
      }
    }
  }
}
await tracesProc.exited;

// Pick most common attribution per shape.
function topPick(counter: Map<string, number>): string {
  let best = "";
  let bestN = -1;
  for (const [k, v] of counter) {
    if (v > bestN) {
      bestN = v;
      best = k;
    }
  }
  return best;
}

const hashes: Record<string, string> = {};
for (const [h, counter] of hashAttrib) hashes[h] = topPick(counter);

const structs: Record<string, string> = {};
for (const [s, counter] of structAttrib) structs[s] = topPick(counter);

// Diagnostic stderr
const ambiguous = [...hashAttrib.entries()].filter(([, c]) => c.size > 1);
console.error(
  `Discovered ${Object.keys(hashes).length} hash shapes, ` +
    `${Object.keys(structs).length} struct shapes from ${sampleCount} samples.`,
);
if (ambiguous.length > 0) {
  console.error(
    `  ${ambiguous.length} shapes had >1 candidate (picked most common):`,
  );
  for (const [h, c] of ambiguous.slice(0, 5)) {
    const top = [...c.entries()].sort((a, b) => b[1] - a[1]).slice(0, 3);
    console.error(`    ${h.slice(0, 16)}…  ${JSON.stringify(top)}`);
  }
}

// Stable, sorted output like Python's sort_keys
function sortKeys<T>(obj: Record<string, T>): Record<string, T> {
  const sorted: Record<string, T> = {};
  for (const k of Object.keys(obj).sort()) sorted[k] = obj[k];
  return sorted;
}
console.log(
  JSON.stringify(
    { hashes: sortKeys(hashes), structs: sortKeys(structs) },
    null,
    2,
  ),
);
