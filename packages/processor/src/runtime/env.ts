/**
 * RuntimeEnv manager — declarative records describing where dynamic
 * validation will run (Android emulator, Firecracker microVM, frida-
 * device). Persisted as JSON under `data/<projectId>/envs/` so re-runs
 * can reattach to a warm snapshot.
 *
 * The actual VM provisioning happens in a Provider — DI'd via
 * `RuntimeEnvProvider`. The default provider stubs to `unsupported`
 * unless a real backend (e.g. a Vercel Sandbox / qemu / docker plugin)
 * is wired by the executor plugin.
 */

import fs from "node:fs";
import path from "node:path";
import { envRecordPath, envsDir, type RuntimeEnv, runtimeEnvSchema } from "@deepsec/core";

export interface SpawnEnvSpec {
  kind: RuntimeEnv["kind"];
  arch?: RuntimeEnv["arch"];
  baseImage?: string;
  toolchain?: string[];
  network?: RuntimeEnv["network"];
  seccomp?: RuntimeEnv["seccomp"];
  capabilities?: string[];
  ttlSec?: number;
  /** When set, restore from this snapshot id. */
  snapshot?: string;
}

export interface RuntimeEnvProvider {
  name: string;
  /** Provision a runtime; returns the env id. */
  spawn(spec: SpawnEnvSpec): Promise<RuntimeEnv>;
  /** Tear down a previously spawned env. */
  release(envId: string): Promise<void>;
  /** Capture a warm-boot snapshot. Returns the snapshot id. */
  snapshot?(envId: string): Promise<string>;
  /** Restore a session from a snapshot id. Returns the restored env. */
  restore?(snapshotId: string): Promise<RuntimeEnv>;
}

/**
 * Default provider — refuses to spawn. Real backends (vercel-sandbox-
 * emulator plugin, firecracker plugin) replace this via the executor
 * slot. The stub is what tests inject.
 */
export const unsupportedProvider: RuntimeEnvProvider = {
  name: "unsupported",
  async spawn() {
    throw new Error(
      "No RuntimeEnvProvider configured. Wire one via deepsec.config.ts (executor slot) — " +
        "the default provider does not spawn emulators / VMs.",
    );
  },
  async release() {
    /* no-op */
  },
};

/**
 * Persist a RuntimeEnv record to disk. Idempotent on `id`.
 */
export function saveEnv(projectId: string, env: RuntimeEnv): string {
  const validated = runtimeEnvSchema.parse(env);
  const p = envRecordPath(projectId, validated.id);
  fs.mkdirSync(path.dirname(p), { recursive: true });
  const tmp = p + ".tmp";
  fs.writeFileSync(tmp, JSON.stringify(validated, null, 2));
  fs.renameSync(tmp, p);
  return p;
}

export function loadEnv(projectId: string, envId: string): RuntimeEnv | null {
  const p = envRecordPath(projectId, envId);
  if (!fs.existsSync(p)) return null;
  try {
    return runtimeEnvSchema.parse(JSON.parse(fs.readFileSync(p, "utf-8")));
  } catch {
    return null;
  }
}

export function listEnvs(projectId: string): RuntimeEnv[] {
  const dir = envsDir(projectId);
  if (!fs.existsSync(dir)) return [];
  const out: RuntimeEnv[] = [];
  for (const name of fs.readdirSync(dir)) {
    if (!name.endsWith(".json")) continue;
    try {
      out.push(runtimeEnvSchema.parse(JSON.parse(fs.readFileSync(path.join(dir, name), "utf-8"))));
    } catch {
      /* skip malformed */
    }
  }
  return out;
}

/**
 * High-level helper used by the hypothesis runner: provisions an env
 * via the configured provider AND persists it. Returns the env record.
 */
export async function provisionEnv(
  projectId: string,
  provider: RuntimeEnvProvider,
  spec: SpawnEnvSpec,
): Promise<RuntimeEnv> {
  const env = await provider.spawn(spec);
  saveEnv(projectId, env);
  return env;
}
