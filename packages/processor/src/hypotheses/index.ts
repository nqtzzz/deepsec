/**
 * Hypothesis runner — VM-snapshot fan-out for multi-hypothesis bug
 * testing. The contract is described in `core/types.ts:Hypothesis`:
 * each candidate produces ≥ 2 hypotheses, each tested against the same
 * pre-payload snapshot so the outcomes are comparable.
 *
 * The runner is intentionally orchestration-only — it doesn't generate
 * hypotheses (that's the agent's job, gated by the recon prompt). It
 * just walks the agent's hypotheses, snapshots/restores, dispatches
 * the payload, drains events, and classifies confirmed/refuted/inconclusive.
 */

import { randomUUID } from "node:crypto";
import type { DebugEvent, Evidence, Hypothesis, KBEntry } from "@deepsec/core";
import { kbWrite } from "../kb/index.js";
import { DebugEventTape, tapeContainsPattern } from "../runtime/events.js";
import type { RuntimeBackend, SessionRef } from "../runtime/tools.js";

export interface HypothesisRunnerParams {
  projectId: string;
  /** Env id to seed from — must already be provisioned. */
  envId: string;
  hypotheses: Hypothesis[];
  /** Configured backend (real or recording). */
  backend: RuntimeBackend;
  /**
   * Optional KB entries declaring the expected DebugEvent signatures
   * for confirmation. When present, a hypothesis is `confirmed` when
   * its trace contains an event matching one of these patterns.
   */
  expectedEvents?: Array<Partial<DebugEvent>>;
  /** Hard cap on per-hypothesis runtime in ms. Default 30s. */
  perHypothesisTimeoutMs?: number;
  /**
   * Max simultaneous DebugEvent.events polls per hypothesis (so the
   * runner gets at least N samples). Default 3.
   */
  pollAttempts?: number;
  /**
   * Optional dispatch override. Default behavior synthesizes a payload
   * call based on `hypothesis.payloadSpec.kind`:
   *   - "deeplink" → `backend.deeplink({ envId, uri: claim })`
   *   - "intent"   → `backend.intent({ envId, packageName, action })`
   *   - other      → `backend.spawn({ envId, argv: [...] })`
   * Tests inject a stub.
   */
  dispatch?: (h: Hypothesis, envId: string) => Promise<SessionRef>;
}

export interface HypothesisRunResult {
  hypothesis: Hypothesis;
  /** runId of the JSONL trace under data/<projectId>/traces/. */
  traceRunId: string;
  /** Snapshot from which this hypothesis was restored. */
  snapshotId: string;
  /** Drained events the runner observed. */
  events: DebugEvent[];
  /** Updated hypothesis with `status` + `evidence` filled. */
  updated: Hypothesis;
}

/** Default dispatch heuristic — see HypothesisRunnerParams.dispatch. */
async function defaultDispatch(
  hypothesis: Hypothesis,
  envId: string,
  backend: RuntimeBackend,
): Promise<SessionRef> {
  const spec = hypothesis.payloadSpec;
  switch (spec?.kind) {
    case "deeplink":
      return backend.deeplink({ envId, uri: hypothesis.attackVector });
    case "intent":
      return backend.intent({
        envId,
        packageName: hypothesis.preconditions[0] ?? "",
        action: hypothesis.attackVector,
      });
    default:
      return backend.spawn({
        envId,
        argv: ["echo", hypothesis.attackVector.slice(0, 200)],
      });
  }
}

/** Race a promise against a timeout. */
function withTimeout<T>(promise: Promise<T>, ms: number, label: string): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`Timeout (${ms}ms): ${label}`)), ms);
    promise.then(
      (v) => {
        clearTimeout(timer);
        resolve(v);
      },
      (e) => {
        clearTimeout(timer);
        reject(e);
      },
    );
  });
}

/**
 * Fan-out runner. Snapshots once; for each hypothesis, restores from
 * the same snapshot, dispatches the payload, drains events, classifies
 * the verdict, and persists a trace. Returns one `HypothesisRunResult`
 * per hypothesis.
 *
 * The same snapshot is reused for every hypothesis so payload outcomes
 * are independent — mutations from one hypothesis can't leak into another.
 */
export async function runHypotheses(
  params: HypothesisRunnerParams,
): Promise<HypothesisRunResult[]> {
  const {
    projectId,
    envId,
    hypotheses,
    backend,
    expectedEvents,
    perHypothesisTimeoutMs = 30_000,
    pollAttempts = 3,
    dispatch,
  } = params;

  if (hypotheses.length < 2) {
    throw new Error(
      `Hypothesis fan-out requires ≥ 2 hypotheses (got ${hypotheses.length}). ` +
        "The recon-gate requires the agent to enumerate alternatives.",
    );
  }

  // Snapshot the reference env once. All hypotheses restore from this.
  // We provoke the snapshot by spawning a no-op session and snapshotting
  // it; backends that snapshot the env directly will treat the session
  // as a handle.
  const refSession = await backend.spawn({ envId, argv: ["true"] });
  const refSnapshot = await backend.snapshot({ sessionId: refSession.sessionId });
  await backend.terminate({ sessionId: refSession.sessionId });

  const results: HypothesisRunResult[] = [];

  for (const hypothesis of hypotheses) {
    const traceRunId = `hypo-${hypothesis.id}-${randomUUID().slice(0, 8)}`;
    const tape = new DebugEventTape(projectId, traceRunId);

    const updated: Hypothesis = { ...hypothesis, status: "running" };
    let session: SessionRef | null = null;

    try {
      // Restore env from the reference snapshot for this hypothesis.
      const restoredEnv = await backend.restore({ snapshotId: refSnapshot.snapshotId });

      // Dispatch the payload.
      const dispatcher = dispatch ?? ((h, e) => defaultDispatch(h, e, backend));
      session = await withTimeout(
        dispatcher({ ...updated, envId: restoredEnv.id }, restoredEnv.id),
        perHypothesisTimeoutMs,
        `dispatch ${hypothesis.id}`,
      );

      // Drain events. Several polls because backends may stream lazily.
      let observed: DebugEvent[] = [];
      for (let i = 0; i < pollAttempts; i++) {
        const drained = await backend.events({ sessionId: session.sessionId });
        if (drained.length > observed.length) observed = drained;
      }
      tape.writeAll(observed);

      // Classify.
      const evidence: Evidence = {
        debugEvents: [traceRunId],
        snapshotId: refSnapshot.snapshotId,
      };

      const crashEvent = observed.find(
        (e) => e.kind === "crash" || e.kind === "asan" || e.kind === "ubsan" || e.kind === "tsan",
      );
      if (crashEvent) {
        evidence.crashSignal =
          (crashEvent.payload?.signal as string | undefined) ?? crashEvent.kind;
        if (crashEvent.kind === "asan" && typeof crashEvent.payload?.report === "string") {
          evidence.asanReport = crashEvent.payload.report;
        }
      }

      let status: Hypothesis["status"];
      let refutationReason: string | undefined;
      if (expectedEvents && expectedEvents.length > 0) {
        const matched = expectedEvents.some((p) => tapeContainsPattern(observed, p));
        status = matched ? "confirmed" : "refuted";
        if (!matched) {
          refutationReason =
            "no expected event signature observed; payload reached the env but did not produce the predicted effect";
        }
      } else if (crashEvent) {
        status = "confirmed";
      } else if (observed.length === 0) {
        status = "inconclusive";
        refutationReason = "no debug events observed; backend may not have hooks attached";
      } else {
        // Events observed but no crash and no expected-event match —
        // the payload reached the env but didn't trip the bug.
        status = "refuted";
        refutationReason = "payload dispatched but no crash / expected-event signature observed";
      }

      results.push({
        hypothesis,
        traceRunId,
        snapshotId: refSnapshot.snapshotId,
        events: observed,
        updated: {
          ...updated,
          status,
          evidence,
          refutationReason,
        },
      });
    } catch (err) {
      // Hard failure — record as inconclusive with a reason.
      results.push({
        hypothesis,
        traceRunId,
        snapshotId: refSnapshot.snapshotId,
        events: [],
        updated: {
          ...updated,
          status: "inconclusive",
          evidence: { debugEvents: [traceRunId], snapshotId: refSnapshot.snapshotId },
          refutationReason: `dispatch error: ${(err as Error).message ?? String(err)}`,
        },
      });
    } finally {
      tape.close();
      if (session) {
        try {
          await backend.terminate({ sessionId: session.sessionId });
        } catch {
          /* best-effort */
        }
      }
    }
  }

  return results;
}

/**
 * Persist a confirmed hypothesis as a `poc` KBEntry so future runs
 * benefit. Idempotent on hypothesis id.
 */
export function persistPocFromConfirmedHypothesis(args: {
  hypothesis: Hypothesis;
  vulnSlug: string;
  techTags: string[];
  finding: { title: string; description: string };
}): string {
  const { hypothesis, vulnSlug, techTags, finding } = args;
  if (hypothesis.status !== "confirmed") {
    throw new Error("Refusing to persist non-confirmed hypothesis as a PoC.");
  }
  const entry: KBEntry = {
    id: `poc-${hypothesis.id}`,
    kind: "poc",
    title: `PoC: ${finding.title}`,
    body: `${finding.description}\n\n## Reproduction\n\n${hypothesis.preconditions
      .map((p, i) => `${i + 1}. ${p}`)
      .join("\n")}\n\n## Attack vector\n\n${hypothesis.attackVector}`,
    vulnSlugs: [vulnSlug],
    techTags,
    preconditions: hypothesis.preconditions,
    payloadTemplate: hypothesis.payloadSpec ? JSON.stringify(hypothesis.payloadSpec) : undefined,
    source: "agent",
    createdAt: new Date().toISOString(),
  };
  return kbWrite(entry, { proposed: true });
}
