/**
 * Remote tool bus — surfaces runtime primitives to the agent. The
 * bus is provider-agnostic; the actual `spawn` / `fridaHook` /
 * `events` calls are routed to a `RuntimeBackend` injected per run
 * (real backend talks to adb/frida/qemu; tests inject a stub backend
 * that records calls and returns deterministic events).
 *
 * Calling shape mirrors the Claude Agent SDK / OpenAI Codex tool
 * registration: each tool has a name, JSON schema for inputs, and
 * an execute function. The hypothesis runner wires these into the
 * agent's allowed-tools list when an APK batch is in flight.
 */

import { randomUUID } from "node:crypto";
import type { DebugEvent, RuntimeEnv } from "@deepsec/core";

export interface ToolDefinition<I = unknown, O = unknown> {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
  execute(input: I): Promise<O>;
}

export interface SpawnArgs {
  envId: string;
  argv: string[];
  cwd?: string;
  envVars?: Record<string, string>;
  /** Optional stdin payload (binary-safe via base64). */
  stdinB64?: string;
}

export interface SessionRef {
  sessionId: string;
  envId: string;
}

export interface FridaHookArgs {
  sessionId: string;
  /** Frida JS script source. */
  script: string;
}

export interface IntentArgs {
  envId: string;
  packageName: string;
  action: string;
  extras?: Record<string, string>;
}

export interface DeeplinkArgs {
  envId: string;
  uri: string;
}

export interface SnapshotRef {
  snapshotId: string;
  envId: string;
}

export interface RuntimeBackend {
  /** Start a process inside the env, returns a session id. */
  spawn(args: SpawnArgs): Promise<SessionRef>;
  /** Inject a Frida JS hook into the running session. */
  fridaHook(args: FridaHookArgs): Promise<void>;
  /** Synthesize an Android Intent. */
  intent(args: IntentArgs): Promise<SessionRef>;
  /** Invoke a deeplink (ACTION_VIEW with the URI). */
  deeplink(args: DeeplinkArgs): Promise<SessionRef>;
  /** Drain new events from the session since a timestamp. */
  events(args: { sessionId: string; sinceTs?: number }): Promise<DebugEvent[]>;
  /** Capture a snapshot at the current state of the session's env. */
  snapshot(args: { sessionId: string }): Promise<SnapshotRef>;
  /** Restore an env from a snapshot. */
  restore(args: { snapshotId: string }): Promise<RuntimeEnv>;
  /** Tear down a session. */
  terminate(args: { sessionId: string }): Promise<void>;
}

/** Stub backend that throws — replaced by tests / real plugin. */
export const unsupportedBackend: RuntimeBackend = {
  async spawn() {
    throw new Error("No RuntimeBackend configured.");
  },
  async fridaHook() {
    throw new Error("No RuntimeBackend configured.");
  },
  async intent() {
    throw new Error("No RuntimeBackend configured.");
  },
  async deeplink() {
    throw new Error("No RuntimeBackend configured.");
  },
  async events() {
    throw new Error("No RuntimeBackend configured.");
  },
  async snapshot() {
    throw new Error("No RuntimeBackend configured.");
  },
  async restore() {
    throw new Error("No RuntimeBackend configured.");
  },
  async terminate() {
    throw new Error("No RuntimeBackend configured.");
  },
};

/**
 * Build a set of tool definitions wired to a backend. The agent SDK
 * calls these by name; results round-trip as JSON.
 */
export function buildRuntimeTools(backend: RuntimeBackend): ToolDefinition[] {
  return [
    {
      name: "runtime.spawn",
      description: "Start a process inside a runtime env; returns sessionId.",
      inputSchema: {
        type: "object",
        properties: {
          envId: { type: "string" },
          argv: { type: "array", items: { type: "string" } },
          cwd: { type: "string" },
          envVars: { type: "object" },
          stdinB64: { type: "string" },
        },
        required: ["envId", "argv"],
      },
      execute: (i) => backend.spawn(i as SpawnArgs).then((r) => r as unknown),
    },
    {
      name: "runtime.fridaHook",
      description: "Inject a Frida JS script into a running session.",
      inputSchema: {
        type: "object",
        properties: { sessionId: { type: "string" }, script: { type: "string" } },
        required: ["sessionId", "script"],
      },
      execute: (i) => backend.fridaHook(i as FridaHookArgs).then(() => ({ ok: true })),
    },
    {
      name: "runtime.intent",
      description: "Synthesize an Android Intent against a package.",
      inputSchema: {
        type: "object",
        properties: {
          envId: { type: "string" },
          packageName: { type: "string" },
          action: { type: "string" },
          extras: { type: "object" },
        },
        required: ["envId", "packageName", "action"],
      },
      execute: (i) => backend.intent(i as IntentArgs).then((r) => r as unknown),
    },
    {
      name: "runtime.deeplink",
      description: "Invoke a deeplink URI in the env.",
      inputSchema: {
        type: "object",
        properties: { envId: { type: "string" }, uri: { type: "string" } },
        required: ["envId", "uri"],
      },
      execute: (i) => backend.deeplink(i as DeeplinkArgs).then((r) => r as unknown),
    },
    {
      name: "runtime.events",
      description: "Poll DebugEvents from a session since a timestamp.",
      inputSchema: {
        type: "object",
        properties: { sessionId: { type: "string" }, sinceTs: { type: "number" } },
        required: ["sessionId"],
      },
      execute: (i) =>
        backend.events(i as { sessionId: string; sinceTs?: number }).then((events) => ({ events })),
    },
    {
      name: "runtime.snapshot",
      description: "Capture a snapshot at the session's current state.",
      inputSchema: {
        type: "object",
        properties: { sessionId: { type: "string" } },
        required: ["sessionId"],
      },
      execute: (i) => backend.snapshot(i as { sessionId: string }).then((r) => r as unknown),
    },
    {
      name: "runtime.restore",
      description: "Restore an env from a snapshot id.",
      inputSchema: {
        type: "object",
        properties: { snapshotId: { type: "string" } },
        required: ["snapshotId"],
      },
      execute: (i) => backend.restore(i as { snapshotId: string }).then((r) => r as unknown),
    },
    {
      name: "runtime.terminate",
      description: "Tear down a session.",
      inputSchema: {
        type: "object",
        properties: { sessionId: { type: "string" } },
        required: ["sessionId"],
      },
      execute: (i) => backend.terminate(i as { sessionId: string }).then(() => ({ ok: true })),
    },
  ];
}

// --- Recording backend used in tests + dry-run ----------------------------

/**
 * A backend that records every call into an in-memory log AND returns
 * deterministic responses (queued by the caller). Used by:
 *   - the hypothesis-runner unit tests
 *   - `process --dry-run` to show the agent the tools without running
 *     real emulators.
 */
export class RecordingBackend implements RuntimeBackend {
  public readonly calls: Array<{ name: string; args: unknown }> = [];
  public readonly eventQueue: Map<string, DebugEvent[]> = new Map();
  public readonly sessions: Map<string, SessionRef> = new Map();

  /** Pre-load events that `events()` will return for a given session. */
  enqueueEvents(sessionId: string, events: DebugEvent[]): void {
    const existing = this.eventQueue.get(sessionId) ?? [];
    this.eventQueue.set(sessionId, [...existing, ...events]);
  }

  async spawn(args: SpawnArgs): Promise<SessionRef> {
    this.calls.push({ name: "spawn", args });
    const ref: SessionRef = { sessionId: `sess-${randomUUID().slice(0, 8)}`, envId: args.envId };
    this.sessions.set(ref.sessionId, ref);
    return ref;
  }
  async fridaHook(args: FridaHookArgs): Promise<void> {
    this.calls.push({ name: "fridaHook", args });
  }
  async intent(args: IntentArgs): Promise<SessionRef> {
    this.calls.push({ name: "intent", args });
    const ref: SessionRef = { sessionId: `sess-${randomUUID().slice(0, 8)}`, envId: args.envId };
    this.sessions.set(ref.sessionId, ref);
    return ref;
  }
  async deeplink(args: DeeplinkArgs): Promise<SessionRef> {
    this.calls.push({ name: "deeplink", args });
    const ref: SessionRef = { sessionId: `sess-${randomUUID().slice(0, 8)}`, envId: args.envId };
    this.sessions.set(ref.sessionId, ref);
    return ref;
  }
  async events({
    sessionId,
    sinceTs,
  }: {
    sessionId: string;
    sinceTs?: number;
  }): Promise<DebugEvent[]> {
    this.calls.push({ name: "events", args: { sessionId, sinceTs } });
    const queued = this.eventQueue.get(sessionId) ?? [];
    if (sinceTs === undefined) return queued;
    return queued.filter((e) => e.ts >= sinceTs);
  }
  async snapshot({ sessionId }: { sessionId: string }): Promise<SnapshotRef> {
    this.calls.push({ name: "snapshot", args: { sessionId } });
    const session = this.sessions.get(sessionId);
    return { snapshotId: `snap-${randomUUID().slice(0, 8)}`, envId: session?.envId ?? "unknown" };
  }
  async restore({ snapshotId }: { snapshotId: string }): Promise<RuntimeEnv> {
    this.calls.push({ name: "restore", args: { snapshotId } });
    return {
      id: `env-from-${snapshotId}`,
      kind: "emulator",
      arch: "arm64",
      baseImage: "android-13",
      toolchain: ["frida", "adb"],
      network: "egress-allowlist",
      seccomp: "default",
      ttlSec: 600,
      createdAt: new Date().toISOString(),
      snapshot: snapshotId,
    };
  }
  async terminate({ sessionId }: { sessionId: string }): Promise<void> {
    this.calls.push({ name: "terminate", args: { sessionId } });
    this.sessions.delete(sessionId);
  }
}
