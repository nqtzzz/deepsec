import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { DebugEvent, RuntimeEnv } from "@deepsec/core";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { listEnvs, loadEnv, provisionEnv, saveEnv, unsupportedProvider } from "../runtime/env.js";
import {
  DebugEventTape,
  eventMatches,
  listTapes,
  readTape,
  tapeContainsPattern,
} from "../runtime/events.js";
import { buildRuntimeTools, RecordingBackend, unsupportedBackend } from "../runtime/tools.js";

let tmpRoot: string;
let prevDataRoot: string | undefined;

beforeEach(() => {
  tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "deepsec-runtime-"));
  prevDataRoot = process.env.DEEPSEC_DATA_ROOT;
  process.env.DEEPSEC_DATA_ROOT = tmpRoot;
});

afterEach(() => {
  if (prevDataRoot === undefined) delete process.env.DEEPSEC_DATA_ROOT;
  else process.env.DEEPSEC_DATA_ROOT = prevDataRoot;
  fs.rmSync(tmpRoot, { recursive: true, force: true });
});

function mkEnv(over: Partial<RuntimeEnv> = {}): RuntimeEnv {
  return {
    id: "emu-1",
    kind: "emulator",
    arch: "arm64",
    baseImage: "android-13",
    toolchain: ["adb", "frida"],
    network: "egress-allowlist",
    seccomp: "default",
    ttlSec: 600,
    createdAt: "2026-01-01T00:00:00Z",
    ...over,
  };
}

describe("env manager: save/load/list", () => {
  it("saveEnv + loadEnv round-trip", () => {
    saveEnv("proj", mkEnv());
    const loaded = loadEnv("proj", "emu-1");
    expect(loaded?.id).toBe("emu-1");
    expect(loaded?.kind).toBe("emulator");
  });

  it("loadEnv returns null when missing", () => {
    expect(loadEnv("proj", "ghost")).toBeNull();
  });

  it("listEnvs returns all saved envs", () => {
    saveEnv("proj", mkEnv({ id: "a" }));
    saveEnv("proj", mkEnv({ id: "b", kind: "frida-device" }));
    const ids = listEnvs("proj")
      .map((e) => e.id)
      .sort();
    expect(ids).toEqual(["a", "b"]);
  });

  it("listEnvs returns [] when env dir doesn't exist", () => {
    expect(listEnvs("nonexistent")).toEqual([]);
  });

  it("rejects an env id with separator", () => {
    expect(() => saveEnv("proj", mkEnv({ id: "../escape" }))).toThrow(/Invalid envId/);
  });

  it("provisionEnv calls provider.spawn and persists", async () => {
    const env = await provisionEnv(
      "proj",
      {
        name: "test",
        async spawn(spec) {
          return mkEnv({ id: "spawned", kind: spec.kind });
        },
        async release() {},
      },
      { kind: "frida-device" },
    );
    expect(env.id).toBe("spawned");
    expect(loadEnv("proj", "spawned")?.kind).toBe("frida-device");
  });

  it("unsupportedProvider.spawn throws", async () => {
    await expect(unsupportedProvider.spawn({ kind: "emulator" })).rejects.toThrow(
      /No RuntimeEnvProvider/,
    );
  });
});

describe("debug event tape", () => {
  function ev(
    kind: DebugEvent["kind"],
    ts: number,
    payload: Record<string, unknown> = {},
  ): DebugEvent {
    return { ts, kind, payload };
  }

  it("DebugEventTape append + read round-trip", () => {
    const tape = new DebugEventTape("proj", "run1");
    tape.write(ev("syscall", 1, { name: "openat" }));
    tape.write(ev("frida_hook", 2, { fn: "loadUrl" }));
    tape.close();

    const read = readTape("proj", "run1");
    expect(read).toHaveLength(2);
    expect(read[0].kind).toBe("syscall");
    expect(read[1].kind).toBe("frida_hook");
  });

  it("readTape skips malformed lines (partial last write)", () => {
    fs.mkdirSync(path.join(tmpRoot, "proj", "traces"), { recursive: true });
    fs.writeFileSync(
      path.join(tmpRoot, "proj", "traces", "run1.jsonl"),
      `${JSON.stringify({ ts: 1, kind: "syscall" })}\n{not json\n${JSON.stringify({ ts: 2, kind: "exec" })}\n`,
    );
    const events = readTape("proj", "run1");
    expect(events).toHaveLength(2);
  });

  it("listTapes returns runIds without extension", () => {
    const t1 = new DebugEventTape("proj", "alpha");
    t1.write(ev("syscall", 1));
    t1.close();
    const t2 = new DebugEventTape("proj", "beta");
    t2.write(ev("syscall", 1));
    t2.close();
    expect(listTapes("proj")).toEqual(["alpha", "beta"]);
  });

  it("write rejects an event missing required fields", () => {
    const tape = new DebugEventTape("proj", "run1");
    expect(() => tape.write({ ts: "x" } as unknown as DebugEvent)).toThrow();
  });

  it("rejects runId with separator", () => {
    expect(() => new DebugEventTape("proj", "../escape")).toThrow(/Invalid runId/);
  });
});

describe("eventMatches + tapeContainsPattern", () => {
  it("matches by kind only", () => {
    const event: DebugEvent = { ts: 1, kind: "crash" };
    expect(eventMatches(event, { kind: "crash" })).toBe(true);
    expect(eventMatches(event, { kind: "syscall" })).toBe(false);
  });

  it("matches by payload subset", () => {
    const event: DebugEvent = {
      ts: 1,
      kind: "syscall",
      payload: { name: "openat", path: "/data" },
    };
    expect(eventMatches(event, { payload: { name: "openat" } })).toBe(true);
    expect(eventMatches(event, { payload: { name: "execve" } })).toBe(false);
  });

  it("matches by stack-frame prefix", () => {
    const event: DebugEvent = {
      ts: 1,
      kind: "frida_hook",
      stack: [{ symbol: "WebView.loadUrl" }, { symbol: "Activity.onCreate" }, { symbol: "main" }],
    };
    expect(eventMatches(event, { stack: [{ symbol: "WebView.loadUrl" }] })).toBe(true);
    expect(eventMatches(event, { stack: [{ symbol: "different" }] })).toBe(false);
  });

  it("tapeContainsPattern finds at least one match across the tape", () => {
    const events: DebugEvent[] = [
      { ts: 1, kind: "syscall", payload: { name: "openat" } },
      { ts: 2, kind: "crash" },
    ];
    expect(tapeContainsPattern(events, { kind: "crash" })).toBe(true);
    expect(tapeContainsPattern(events, { kind: "asan" })).toBe(false);
  });
});

describe("RecordingBackend + buildRuntimeTools", () => {
  it("buildRuntimeTools exposes 8 named tools", () => {
    const tools = buildRuntimeTools(unsupportedBackend);
    const names = tools.map((t) => t.name).sort();
    expect(names).toEqual([
      "runtime.deeplink",
      "runtime.events",
      "runtime.fridaHook",
      "runtime.intent",
      "runtime.restore",
      "runtime.snapshot",
      "runtime.spawn",
      "runtime.terminate",
    ]);
  });

  it("RecordingBackend records all calls", async () => {
    const backend = new RecordingBackend();
    const tools = buildRuntimeTools(backend);

    const spawn = tools.find((t) => t.name === "runtime.spawn")!;
    const sess = (await spawn.execute({ envId: "e1", argv: ["/bin/sh"] })) as { sessionId: string };
    expect(sess.sessionId).toMatch(/^sess-/);

    const events = tools.find((t) => t.name === "runtime.events")!;
    backend.enqueueEvents(sess.sessionId, [{ ts: 1, kind: "syscall" }]);
    const r = (await events.execute({ sessionId: sess.sessionId })) as { events: DebugEvent[] };
    expect(r.events).toHaveLength(1);

    const snapshot = tools.find((t) => t.name === "runtime.snapshot")!;
    const snap = (await snapshot.execute({ sessionId: sess.sessionId })) as {
      snapshotId: string;
    };
    expect(snap.snapshotId).toMatch(/^snap-/);

    expect(backend.calls.map((c) => c.name)).toEqual(["spawn", "events", "snapshot"]);
  });

  it("RecordingBackend.events filters by sinceTs", async () => {
    const backend = new RecordingBackend();
    const sess = await backend.spawn({ envId: "e1", argv: [] });
    backend.enqueueEvents(sess.sessionId, [
      { ts: 1, kind: "syscall" },
      { ts: 5, kind: "exec" },
      { ts: 10, kind: "crash" },
    ]);
    const r = await backend.events({ sessionId: sess.sessionId, sinceTs: 5 });
    expect(r.map((e) => e.kind)).toEqual(["exec", "crash"]);
  });

  it("RecordingBackend.restore returns a synthesized env carrying the snapshot id", async () => {
    const backend = new RecordingBackend();
    const env = await backend.restore({ snapshotId: "snap-x" });
    expect(env.snapshot).toBe("snap-x");
  });

  it("unsupportedBackend rejects every call", async () => {
    await expect(unsupportedBackend.spawn({ envId: "e", argv: [] })).rejects.toThrow();
    await expect(unsupportedBackend.events({ sessionId: "s" })).rejects.toThrow();
  });
});
