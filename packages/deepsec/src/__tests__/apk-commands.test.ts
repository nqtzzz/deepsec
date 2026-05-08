import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { kbWrite } from "@deepsec/processor";
import { Command } from "commander";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { registerApkCommands } from "../commands/apk.js";

let tmpRoot: string;
let prevDataRoot: string | undefined;
let prevCwd: string;
let logSpy: ReturnType<typeof vi_capture>;

function vi_capture() {
  const lines: string[] = [];
  const original = console.log;
  console.log = (...args: unknown[]) => {
    lines.push(args.map(String).join(" "));
  };
  return {
    lines,
    restore: () => {
      console.log = original;
    },
  };
}

beforeEach(() => {
  tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "deepsec-cli-apk-"));
  prevDataRoot = process.env.DEEPSEC_DATA_ROOT;
  process.env.DEEPSEC_DATA_ROOT = tmpRoot;
  prevCwd = process.cwd();
  logSpy = vi_capture();
});

afterEach(() => {
  if (prevDataRoot === undefined) delete process.env.DEEPSEC_DATA_ROOT;
  else process.env.DEEPSEC_DATA_ROOT = prevDataRoot;
  process.chdir(prevCwd);
  logSpy.restore();
  fs.rmSync(tmpRoot, { recursive: true, force: true });
});

describe("registerApkCommands", () => {
  it("registers `apk` command with subcommands `unpack` and `kb`", () => {
    const program = new Command();
    registerApkCommands(program);
    const apk = program.commands.find((c) => c.name() === "apk");
    expect(apk).toBeDefined();
    const subnames = apk!.commands.map((c) => c.name()).sort();
    expect(subnames).toEqual(["kb", "unpack"]);
    const kb = apk!.commands.find((c) => c.name() === "kb")!;
    const kbSubs = kb.commands.map((c) => c.name()).sort();
    expect(kbSubs).toEqual(["list", "promote"]);
  });

  it("apk unpack rejects missing APK", async () => {
    const program = new Command();
    registerApkCommands(program);
    program.exitOverride(); // throw instead of process.exit
    await expect(
      program.parseAsync([
        "node",
        "test",
        "apk",
        "unpack",
        path.join(tmpRoot, "ghost.apk"),
        "--project-id",
        "p",
      ]),
    ).rejects.toThrow(/APK not found/);
  });

  it("apk kb list reports empty kind", async () => {
    const program = new Command();
    registerApkCommands(program);
    program.exitOverride();
    await program.parseAsync(["node", "test", "apk", "kb", "list", "attack"]);
    expect(logSpy.lines.join("\n")).toMatch(/no attack entries/);
  });

  it("apk kb list shows entries with reviewed/proposed flags", async () => {
    kbWrite({
      id: "alpha",
      kind: "attack",
      title: "Alpha attack",
      body: "...",
      vulnSlugs: [],
      techTags: [],
      source: "agent",
      createdAt: new Date().toISOString(),
    });
    kbWrite(
      {
        id: "beta",
        kind: "attack",
        title: "Beta attack",
        body: "...",
        vulnSlugs: [],
        techTags: [],
        source: "human",
        reviewedBy: "alice",
        createdAt: new Date().toISOString(),
      },
      { proposed: false },
    );
    const program = new Command();
    registerApkCommands(program);
    program.exitOverride();
    await program.parseAsync(["node", "test", "apk", "kb", "list", "attack"]);
    const out = logSpy.lines.join("\n");
    expect(out).toMatch(/alpha/);
    expect(out).toMatch(/beta/);
  });

  it("apk kb promote moves a proposed entry to canonical", async () => {
    kbWrite({
      id: "gamma",
      kind: "vector",
      title: "Gamma vector",
      body: "...",
      vulnSlugs: [],
      techTags: [],
      source: "agent",
      createdAt: new Date().toISOString(),
    });
    const program = new Command();
    registerApkCommands(program);
    program.exitOverride();
    await program.parseAsync([
      "node",
      "test",
      "apk",
      "kb",
      "promote",
      "vector",
      "gamma",
      "--reviewer",
      "alice@example.com",
    ]);
    expect(logSpy.lines.join("\n")).toMatch(/promoted vector\/gamma/);
    // The proposed file should be gone, the canonical file should exist.
    const proposedFile = path.join(tmpRoot, "_kb", "proposed", "attack-vectors", "gamma.json");
    const canonicalFile = path.join(tmpRoot, "_kb", "attack-vectors", "gamma.json");
    expect(fs.existsSync(proposedFile)).toBe(false);
    expect(fs.existsSync(canonicalFile)).toBe(true);
  });

  it("apk kb list rejects unknown kind", async () => {
    const program = new Command();
    registerApkCommands(program);
    program.exitOverride();
    await expect(program.parseAsync(["node", "test", "apk", "kb", "list", "lore"])).rejects.toThrow(
      /Unknown KB kind/,
    );
  });
});
