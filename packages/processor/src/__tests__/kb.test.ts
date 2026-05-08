import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { KBEntry } from "@deepsec/core";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { kbGet, kbList, kbPromote, kbRecon, kbWrite, renderReconBlock } from "../kb/index.js";

let tmpRoot: string;
let prevDataRoot: string | undefined;

beforeEach(() => {
  tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "deepsec-kb-"));
  prevDataRoot = process.env.DEEPSEC_DATA_ROOT;
  process.env.DEEPSEC_DATA_ROOT = tmpRoot;
});

afterEach(() => {
  if (prevDataRoot === undefined) delete process.env.DEEPSEC_DATA_ROOT;
  else process.env.DEEPSEC_DATA_ROOT = prevDataRoot;
  fs.rmSync(tmpRoot, { recursive: true, force: true });
});

function mkEntry(over: Partial<KBEntry> & Pick<KBEntry, "id" | "kind" | "title">): KBEntry {
  return {
    body: "body",
    vulnSlugs: [],
    techTags: [],
    source: "agent",
    createdAt: "2026-01-01T00:00:00Z",
    ...over,
  };
}

describe("kbWrite + kbGet", () => {
  it("writes an agent entry to proposed/ by default", () => {
    const p = kbWrite(mkEntry({ id: "webview-rce", kind: "attack", title: "WebView RCE" }));
    expect(p).toContain(`proposed${path.sep}attacks${path.sep}webview-rce.json`);
    const fetched = kbGet("attack", "webview-rce");
    expect(fetched?.title).toBe("WebView RCE");
  });

  it("writes to canonical when proposed:false", () => {
    const p = kbWrite(mkEntry({ id: "x", kind: "vector", title: "x", source: "human" }), {
      proposed: false,
    });
    expect(p).toContain(`attack-vectors${path.sep}x.json`);
    expect(p).not.toContain("proposed");
  });

  it("kbGet falls back to proposed when canonical is missing", () => {
    kbWrite(mkEntry({ id: "only-proposed", kind: "vector", title: "x" }));
    expect(kbGet("vector", "only-proposed")?.title).toBe("x");
  });

  it("rejects entry id with separator", () => {
    expect(() => kbWrite(mkEntry({ id: "../escape", kind: "attack", title: "x" }))).toThrow(
      /Invalid KB entry id/,
    );
  });

  it("kbWrite is atomic (no .tmp file left after success)", () => {
    kbWrite(mkEntry({ id: "atomic", kind: "attack", title: "x" }));
    const proposedDir = path.join(tmpRoot, "_kb", "proposed", "attacks");
    expect(fs.readdirSync(proposedDir)).toEqual(["atomic.json"]);
  });
});

describe("kbList", () => {
  it("returns canonical + proposed combined", () => {
    kbWrite(mkEntry({ id: "a", kind: "attack", title: "A", source: "human" }), { proposed: false });
    kbWrite(mkEntry({ id: "b", kind: "attack", title: "B" }));
    const all = kbList("attack");
    expect(all.map((e) => e.id).sort()).toEqual(["a", "b"]);
  });

  it("returns [] for an empty kind", () => {
    expect(kbList("poc")).toEqual([]);
  });
});

describe("kbPromote", () => {
  it("moves an entry from proposed to canonical and stamps reviewedBy", () => {
    kbWrite(mkEntry({ id: "p1", kind: "attack", title: "P" }));
    const promoted = kbPromote("attack", "p1", "alice@example.com");
    expect(promoted.reviewedBy).toBe("alice@example.com");
    expect(promoted.updatedAt).toBeDefined();

    // Proposed file gone, canonical file present.
    const proposedFile = path.join(tmpRoot, "_kb", "proposed", "attacks", "p1.json");
    const canonicalFile = path.join(tmpRoot, "_kb", "attacks", "p1.json");
    expect(fs.existsSync(proposedFile)).toBe(false);
    expect(fs.existsSync(canonicalFile)).toBe(true);
  });

  it("throws when there is no proposed entry to promote", () => {
    expect(() => kbPromote("attack", "ghost", "alice")).toThrow(/No proposed/);
  });
});

describe("kbRecon", () => {
  it("returns empty arrays when KB is empty (totalEntriesScanned === 0)", () => {
    const result = kbRecon({ vulnSlugs: ["apk-webview-jsinterface"], techTags: ["android"] });
    expect(result.totalEntriesScanned).toBe(0);
    expect(result.knownAttacks).toEqual([]);
    expect(result.attackSurface).toEqual([]);
  });

  it("ranks entries with shared slug + tag higher than unrelated ones", () => {
    kbWrite(
      mkEntry({
        id: "relevant",
        kind: "attack",
        title: "WebView RCE",
        vulnSlugs: ["apk-webview-jsinterface"],
        techTags: ["apk-jadx"],
      }),
    );
    kbWrite(
      mkEntry({
        id: "unrelated",
        kind: "attack",
        title: "TLS pinning",
        vulnSlugs: ["apk-ssl-pinning-bypass"],
        techTags: ["apk-jadx"],
      }),
    );
    const result = kbRecon({
      vulnSlugs: ["apk-webview-jsinterface"],
      techTags: ["apk-jadx"],
    });
    expect(result.knownAttacks[0].id).toBe("relevant");
  });

  it("ranks reviewed entries above proposed entries with otherwise equal scores", () => {
    kbWrite(
      mkEntry({
        id: "p",
        kind: "attack",
        title: "X",
        vulnSlugs: ["s"],
        techTags: ["t"],
      }),
    );
    kbWrite(
      mkEntry({
        id: "c",
        kind: "attack",
        title: "X",
        vulnSlugs: ["s"],
        techTags: ["t"],
        source: "human",
        reviewedBy: "alice",
      }),
      { proposed: false },
    );
    const result = kbRecon({ vulnSlugs: ["s"], techTags: ["t"] });
    expect(result.knownAttacks[0].id).toBe("c");
  });

  it("respects topK", () => {
    for (let i = 0; i < 12; i++) {
      kbWrite(
        mkEntry({
          id: `e${i}`,
          kind: "vector",
          title: "v",
          vulnSlugs: ["s"],
          techTags: ["t"],
        }),
      );
    }
    const result = kbRecon({ vulnSlugs: ["s"], techTags: ["t"], topK: 3 });
    expect(result.attackVectors).toHaveLength(3);
  });

  it("does not return entries that share neither slug nor tag", () => {
    kbWrite(
      mkEntry({
        id: "isolate",
        kind: "attack",
        title: "X",
        vulnSlugs: ["other"],
        techTags: ["other"],
      }),
    );
    const result = kbRecon({ vulnSlugs: ["s"], techTags: ["t"] });
    expect(result.knownAttacks).toEqual([]);
  });
});

describe("renderReconBlock", () => {
  it("emits the empty-KB warning when totalEntriesScanned is 0", () => {
    const empty = kbRecon({ vulnSlugs: [], techTags: [] });
    const block = renderReconBlock(empty);
    expect(block).toMatch(/KB is empty/);
    expect(block).toMatch(/propose at least one new KB entry/);
  });

  it("lists matching entries with reviewed/proposed flags", () => {
    kbWrite(
      mkEntry({
        id: "rev",
        kind: "attack",
        title: "Reviewed entry",
        vulnSlugs: ["s"],
        techTags: ["t"],
        source: "human",
        reviewedBy: "alice",
      }),
      { proposed: false },
    );
    kbWrite(
      mkEntry({
        id: "prop",
        kind: "attack",
        title: "Proposed entry",
        vulnSlugs: ["s"],
        techTags: ["t"],
      }),
    );
    const block = renderReconBlock(kbRecon({ vulnSlugs: ["s"], techTags: ["t"] }));
    expect(block).toMatch(/Reviewed entry/);
    expect(block).toMatch(/✓ reviewed/);
    expect(block).toMatch(/\(proposed\)/);
  });
});
