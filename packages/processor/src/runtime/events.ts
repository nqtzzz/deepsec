/**
 * Debug-event tape. Unified DebugEvent stream from strace / eBPF /
 * Frida hooks / logcat / sanitizer output, persisted as JSONL under
 * `data/<projectId>/traces/<runId>.jsonl`.
 *
 * The emitter is append-only and crash-safe: each line is flushed on
 * write so a killed process leaves a partial-but-valid prefix.
 */

import fs from "node:fs";
import path from "node:path";
import {
  assertSafeSegment,
  type DebugEvent,
  debugEventSchema,
  tracePath,
  tracesDir,
} from "@deepsec/core";

/** Append-only writer keyed by (projectId, runId). */
export class DebugEventTape {
  private fd: number | null = null;
  private filePath: string;

  constructor(
    public readonly projectId: string,
    public readonly runId: string,
  ) {
    assertSafeSegment(projectId, "projectId");
    assertSafeSegment(runId, "runId");
    fs.mkdirSync(tracesDir(projectId), { recursive: true });
    this.filePath = tracePath(projectId, runId);
  }

  /** Validate + append one event. Throws on schema violation. */
  write(event: DebugEvent): void {
    const validated = debugEventSchema.parse(event);
    if (this.fd === null) {
      this.fd = fs.openSync(this.filePath, "a");
    }
    fs.writeSync(this.fd, JSON.stringify(validated) + "\n");
  }

  /** Append many events. */
  writeAll(events: DebugEvent[]): void {
    for (const e of events) this.write(e);
  }

  close(): void {
    if (this.fd !== null) {
      fs.closeSync(this.fd);
      this.fd = null;
    }
  }

  get path(): string {
    return this.filePath;
  }
}

/** Read all events for a (projectId, runId). Used by post-hoc analysis. */
export function readTape(projectId: string, runId: string): DebugEvent[] {
  assertSafeSegment(projectId, "projectId");
  assertSafeSegment(runId, "runId");
  const p = tracePath(projectId, runId);
  if (!fs.existsSync(p)) return [];
  const out: DebugEvent[] = [];
  const text = fs.readFileSync(p, "utf-8");
  for (const line of text.split("\n")) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    try {
      out.push(debugEventSchema.parse(JSON.parse(trimmed)));
    } catch {
      /* skip malformed lines — append-only files can have a partial last line */
    }
  }
  return out;
}

/** List all tape runIds for a project. */
export function listTapes(projectId: string): string[] {
  assertSafeSegment(projectId, "projectId");
  const dir = tracesDir(projectId);
  if (!fs.existsSync(dir)) return [];
  return fs
    .readdirSync(dir)
    .filter((n) => n.endsWith(".jsonl"))
    .map((n) => path.basename(n, ".jsonl"))
    .sort();
}

// --- Pattern matching against KB expectedEvents ---------------------------

/**
 * Test whether a DebugEvent matches a partial pattern (e.g. from a
 * KBEntry's expectedEvents). All defined fields on the pattern must
 * deep-equal the event; undefined fields on the pattern are wildcards.
 */
export function eventMatches(event: DebugEvent, pattern: Partial<DebugEvent>): boolean {
  if (pattern.kind !== undefined && pattern.kind !== event.kind) return false;
  if (pattern.pid !== undefined && pattern.pid !== event.pid) return false;
  if (pattern.payload !== undefined) {
    for (const [k, v] of Object.entries(pattern.payload)) {
      if (event.payload?.[k] !== v) return false;
    }
  }
  if (pattern.stack !== undefined) {
    // The pattern's stack must be a prefix of the event's stack
    // (top-of-stack frames matter most for symbol matching).
    if (!event.stack || event.stack.length < pattern.stack.length) return false;
    for (let i = 0; i < pattern.stack.length; i++) {
      const ps = pattern.stack[i];
      const es = event.stack[i];
      if (ps.symbol !== undefined && ps.symbol !== es.symbol) return false;
      if (ps.file !== undefined && ps.file !== es.file) return false;
    }
  }
  return true;
}

/** Returns true if the tape contains at least one event matching the pattern. */
export function tapeContainsPattern(events: DebugEvent[], pattern: Partial<DebugEvent>): boolean {
  return events.some((e) => eventMatches(e, pattern));
}
