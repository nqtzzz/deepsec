/**
 * Knowledge Base — persistent store of attack/vector/surface/validation/poc
 * entries that the agent must consult before producing an APK finding
 * (see `forced recon` gate in agents/shared.ts).
 *
 * Layout under `data/_kb/`:
 *   attacks/<id>.json
 *   attack-vectors/<id>.json
 *   attack-surfaces/<id>.json
 *   validation/<id>.json
 *   pocs/<id>.json
 *   proposed/<kind>/<id>.json    # agent-written, awaits human review
 *
 * The KB is empty on first run; the agent populates it via `kbWrite`.
 * Promoted entries (`reviewedBy` set) outrank proposed ones in retrieval.
 */

import fs from "node:fs";
import path from "node:path";
import { type KBEntry, type KBEntryKind, kbDir, kbEntrySchema } from "@deepsec/core";

/** Map kind → directory name on disk. Singular kind, plural folder. */
const KIND_DIRS: Record<KBEntryKind, string> = {
  attack: "attacks",
  vector: "attack-vectors",
  surface: "attack-surfaces",
  validation: "validation",
  poc: "pocs",
};

function entryPath(kind: KBEntryKind, id: string, proposed: boolean): string {
  const sub = proposed ? path.join("proposed", KIND_DIRS[kind]) : KIND_DIRS[kind];
  // Reject id with separators to keep us inside the kb dir. Even though
  // `kbEntryPath` does this for non-proposed entries, the proposed sub-
  // path needs the same guard here.
  if (!/^[a-zA-Z0-9._-]+$/.test(id)) {
    throw new Error(`Invalid KB entry id: ${JSON.stringify(id)}`);
  }
  return path.join(kbDir(), sub, id + ".json");
}

function readEntryFromPath(p: string): KBEntry | null {
  if (!fs.existsSync(p)) return null;
  try {
    const raw = fs.readFileSync(p, "utf-8");
    const parsed = JSON.parse(raw);
    return kbEntrySchema.parse(parsed);
  } catch {
    return null;
  }
}

/** List all entry file paths for a kind, both canonical and proposed. */
function listEntryFiles(kind: KBEntryKind): string[] {
  const out: string[] = [];
  const canonical = path.join(kbDir(), KIND_DIRS[kind]);
  const proposed = path.join(kbDir(), "proposed", KIND_DIRS[kind]);
  for (const dir of [canonical, proposed]) {
    if (!fs.existsSync(dir)) continue;
    for (const name of fs.readdirSync(dir)) {
      if (name.endsWith(".json")) out.push(path.join(dir, name));
    }
  }
  return out;
}

export interface KBWriteOptions {
  /** Write to proposed/ awaiting human review. Default true. */
  proposed?: boolean;
}

/** Atomically write a KB entry. Idempotent on `id`. */
export function kbWrite(entry: KBEntry, options: KBWriteOptions = {}): string {
  const proposed = options.proposed ?? entry.source === "agent";
  const validated = kbEntrySchema.parse(entry);
  const p = entryPath(validated.kind, validated.id, proposed);
  fs.mkdirSync(path.dirname(p), { recursive: true });
  // Atomic write: temp file → rename, so concurrent reads never see
  // half-written JSON.
  const tmp = p + ".tmp";
  fs.writeFileSync(tmp, JSON.stringify(validated, null, 2));
  fs.renameSync(tmp, p);
  return p;
}

/** Look up a single entry by kind + id (canonical first, then proposed). */
export function kbGet(kind: KBEntryKind, id: string): KBEntry | null {
  return (
    readEntryFromPath(entryPath(kind, id, false)) ?? readEntryFromPath(entryPath(kind, id, true))
  );
}

/** List all KB entries of a given kind. */
export function kbList(kind: KBEntryKind): KBEntry[] {
  const out: KBEntry[] = [];
  for (const p of listEntryFiles(kind)) {
    const e = readEntryFromPath(p);
    if (e) out.push(e);
  }
  return out;
}

/**
 * Promote a proposed entry to canonical. Throws if the proposed entry
 * doesn't exist; safe no-op if already promoted.
 */
export function kbPromote(kind: KBEntryKind, id: string, reviewer: string): KBEntry {
  const proposedPath = entryPath(kind, id, true);
  const canonicalPath = entryPath(kind, id, false);
  const entry = readEntryFromPath(proposedPath);
  if (!entry) {
    throw new Error(`No proposed KB entry for ${kind}/${id}`);
  }
  const promoted: KBEntry = {
    ...entry,
    reviewedBy: reviewer,
    updatedAt: new Date().toISOString(),
  };
  const validated = kbEntrySchema.parse(promoted);
  fs.mkdirSync(path.dirname(canonicalPath), { recursive: true });
  fs.writeFileSync(canonicalPath, JSON.stringify(validated, null, 2));
  fs.unlinkSync(proposedPath);
  return validated;
}

// --- Recon ----------------------------------------------------------------

export interface ReconQuery {
  /** File the agent is investigating; provided for future signal use. */
  filePath?: string;
  /** Vulnerability slugs in scope (e.g. matched candidates). */
  vulnSlugs: string[];
  /** Detected tech tags in scope. */
  techTags: string[];
  /** Optional free-text query for vector-style retrieval. */
  query?: string;
  /** Cap on entries returned per kind. Default 8. */
  topK?: number;
}

export interface ReconResult {
  attackSurface: KBEntry[];
  attackVectors: KBEntry[];
  knownAttacks: KBEntry[];
  priorPoCs: KBEntry[];
  validationMethods: KBEntry[];
  /** Total entries the recon walked (informational). */
  totalEntriesScanned: number;
}

/**
 * Score how relevant an entry is for a given query. Pure heuristic:
 * +3 for each shared vulnSlug
 * +2 for each shared techTag
 * +1 for keyword hit in title/body (when `query` is provided)
 * +1 if the entry is reviewed (canonical)
 * Newer entries get a tiny recency bonus (≤ 0.5) to break ties.
 */
function scoreEntry(entry: KBEntry, query: ReconQuery): number {
  const slugSet = new Set(query.vulnSlugs);
  const tagSet = new Set(query.techTags);
  let core = 0;
  for (const s of entry.vulnSlugs) if (slugSet.has(s)) core += 3;
  for (const t of entry.techTags) if (tagSet.has(t)) core += 2;
  if (query.query) {
    const needle = query.query.toLowerCase();
    if (entry.title.toLowerCase().includes(needle)) core += 2;
    if (entry.body.toLowerCase().includes(needle)) core += 1;
  }
  // Bail out early when the entry has no real overlap with the query —
  // recency / reviewed bumps are tie-breakers, not standalone signals,
  // so a totally unrelated entry should still score 0.
  if (core === 0) return 0;
  let score = core;
  if (entry.reviewedBy) score += 1;
  // Recency tie-breaker: ms-since-1970 normalized into a [0, 0.5] bump.
  const ts = Date.parse(entry.updatedAt ?? entry.createdAt);
  if (Number.isFinite(ts)) {
    score += Math.min(0.5, ts / 1e15);
  }
  return score;
}

function topMatches(kind: KBEntryKind, query: ReconQuery): KBEntry[] {
  const all = kbList(kind);
  const scored = all
    .map((e) => ({ e, s: scoreEntry(e, query) }))
    .filter(({ s }) => s > 0)
    .sort((a, b) => b.s - a.s);
  const k = query.topK ?? 8;
  return scored.slice(0, k).map(({ e }) => e);
}

/**
 * The recon-gate entry point. Returns up to topK relevant entries per
 * kind. Returns empty arrays when the KB is empty — the recon-gate
 * still requires the agent to *call* this and record `reconRefs[]`,
 * even if the array is empty (in which case the agent must propose
 * new entries).
 */
export function kbRecon(query: ReconQuery): ReconResult {
  return {
    attackSurface: topMatches("surface", query),
    attackVectors: topMatches("vector", query),
    knownAttacks: topMatches("attack", query),
    priorPoCs: topMatches("poc", query),
    validationMethods: topMatches("validation", query),
    totalEntriesScanned:
      kbList("surface").length +
      kbList("vector").length +
      kbList("attack").length +
      kbList("poc").length +
      kbList("validation").length,
  };
}

/** Render a recon result as a markdown block to inline into a prompt. */
export function renderReconBlock(result: ReconResult): string {
  if (result.totalEntriesScanned === 0) {
    return [
      "## Recon (Knowledge Base)",
      "",
      "_KB is empty._ You MUST still produce hypotheses, but you also MUST",
      "propose at least one new KB entry via `kb.write` covering the",
      "attack-surface or attack-vector you investigated. Returning a",
      "finding without `reconRefs[]` and without proposing new entries",
      "will be rejected.",
    ].join("\n");
  }

  const sections: string[] = ["## Recon (Knowledge Base)"];
  const blocks: Array<[string, KBEntry[]]> = [
    ["Attack Surface", result.attackSurface],
    ["Attack Vectors", result.attackVectors],
    ["Known Attacks", result.knownAttacks],
    ["Prior PoCs", result.priorPoCs],
    ["Validation Methods", result.validationMethods],
  ];
  for (const [label, entries] of blocks) {
    if (entries.length === 0) continue;
    sections.push("");
    sections.push(`### ${label}`);
    for (const e of entries) {
      const flags: string[] = [];
      if (e.reviewedBy) flags.push("✓ reviewed");
      if (!e.reviewedBy) flags.push("(proposed)");
      sections.push(
        `- \`${e.id}\` — **${e.title}**${flags.length ? ` _${flags.join(" / ")}_` : ""}`,
      );
    }
  }
  sections.push("");
  sections.push(
    "Cite the entry IDs you used in the `reconRefs` field of every finding you produce.",
  );
  return sections.join("\n");
}
