import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  envRecordPath,
  envsDir,
  kbDir,
  kbEntryPath,
  kbKindDir,
  kbProjectDir,
  smaliDir,
  tracePath,
  tracesDir,
  unpackedDir,
} from "../paths.js";

describe("apk / binary paths", () => {
  it("unpackedDir uses sha-keyed subfolder", () => {
    expect(unpackedDir("myapp", "abc123")).toBe(path.join("data", "myapp", "unpacked", "abc123"));
  });

  it("unpackedDir returns base when sha omitted", () => {
    expect(unpackedDir("myapp")).toBe(path.join("data", "myapp", "unpacked"));
  });

  it("smaliDir is sha-keyed", () => {
    expect(smaliDir("myapp", "deadbeef")).toBe(path.join("data", "myapp", "smali", "deadbeef"));
  });

  it("envsDir + envRecordPath follow convention", () => {
    expect(envsDir("myapp")).toBe(path.join("data", "myapp", "envs"));
    expect(envRecordPath("myapp", "emu1")).toBe(path.join("data", "myapp", "envs", "emu1.json"));
  });

  it("tracesDir + tracePath follow convention", () => {
    expect(tracesDir("myapp")).toBe(path.join("data", "myapp", "traces"));
    expect(tracePath("myapp", "run42")).toBe(path.join("data", "myapp", "traces", "run42.jsonl"));
  });

  it("kbDir lives outside any project under _kb", () => {
    expect(kbDir()).toBe(path.join("data", "_kb"));
  });

  it("kbKindDir + kbEntryPath", () => {
    expect(kbKindDir("attacks")).toBe(path.join("data", "_kb", "attacks"));
    expect(kbEntryPath("attacks", "webview-rce")).toBe(
      path.join("data", "_kb", "attacks", "webview-rce.json"),
    );
  });

  it("kbProjectDir is project-scoped", () => {
    expect(kbProjectDir("myapp")).toBe(path.join("data", "myapp", "kb"));
  });

  // Path-traversal guards must apply to the new segments too.
  describe("path-traversal protection", () => {
    it("unpackedDir rejects '..' sha", () => {
      expect(() => unpackedDir("myapp", "..")).toThrow(/Invalid apkSha256/);
    });

    it("smaliDir rejects sha with separator", () => {
      expect(() => smaliDir("myapp", "../escape")).toThrow(/Invalid apkSha256/);
    });

    it("envRecordPath rejects null-byte envId", () => {
      expect(() => envRecordPath("myapp", "foo\0bar")).toThrow(/null byte/);
    });

    it("kbEntryPath rejects '..' id", () => {
      expect(() => kbEntryPath("attacks", "..")).toThrow(/Invalid kbEntryId/);
    });

    it("kbKindDir rejects kind with separator", () => {
      expect(() => kbKindDir("../escape")).toThrow(/Invalid kbKind/);
    });

    it("tracePath rejects absolute runId", () => {
      expect(() => tracePath("myapp", "/etc/passwd")).toThrow(/Invalid runId/);
    });
  });
});
