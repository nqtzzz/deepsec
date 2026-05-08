import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { DebugEvent, Hypothesis } from "@deepsec/core";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { persistPocFromConfirmedHypothesis, runHypotheses } from "../hypotheses/index.js";
import { kbGet } from "../kb/index.js";
import { readTape } from "../runtime/events.js";
import { RecordingBackend } from "../runtime/tools.js";

let tmpRoot: string;
let prevDataRoot: string | undefined;

beforeEach(() => {
  tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "deepsec-hypo-"));
  prevDataRoot = process.env.DEEPSEC_DATA_ROOT;
  process.env.DEEPSEC_DATA_ROOT = tmpRoot;
});

afterEach(() => {
  if (prevDataRoot === undefined) delete process.env.DEEPSEC_DATA_ROOT;
  else process.env.DEEPSEC_DATA_ROOT = prevDataRoot;
  fs.rmSync(tmpRoot, { recursive: true, force: true });
});

function mkHypo(over: Partial<Hypothesis> & Pick<Hypothesis, "id">): Hypothesis {
  return {
    claim: "claim",
    attackVector: "myapp://open",
    preconditions: [],
    payloadSpec: { kind: "deeplink" },
    status: "pending",
    confidence: "medium",
    ...over,
  };
}

describe("runHypotheses — VM snapshot fan-out", () => {
  it("requires ≥ 2 hypotheses (recon-gate floor)", async () => {
    const backend = new RecordingBackend();
    await expect(
      runHypotheses({
        projectId: "p",
        envId: "e1",
        hypotheses: [mkHypo({ id: "h1" })],
        backend,
      }),
    ).rejects.toThrow(/≥ 2 hypotheses/);
  });

  it("snapshots once and restores per hypothesis (key invariant)", async () => {
    const backend = new RecordingBackend();
    const results = await runHypotheses({
      projectId: "p",
      envId: "e1",
      hypotheses: [mkHypo({ id: "h1" }), mkHypo({ id: "h2" }), mkHypo({ id: "h3" })],
      backend,
    });

    const snapshotCalls = backend.calls.filter((c) => c.name === "snapshot");
    const restoreCalls = backend.calls.filter((c) => c.name === "restore");
    expect(snapshotCalls).toHaveLength(1);
    expect(restoreCalls).toHaveLength(3);
    // All hypotheses got the same snapshotId.
    const snapshotIds = new Set(results.map((r) => r.snapshotId));
    expect(snapshotIds.size).toBe(1);
  });

  it("dispatches deeplink hypotheses via backend.deeplink", async () => {
    const backend = new RecordingBackend();
    await runHypotheses({
      projectId: "p",
      envId: "e1",
      hypotheses: [
        mkHypo({ id: "h1", payloadSpec: { kind: "deeplink" }, attackVector: "myapp://open" }),
        mkHypo({ id: "h2", payloadSpec: { kind: "deeplink" }, attackVector: "myapp://exec" }),
      ],
      backend,
    });
    const dispatched = backend.calls.filter((c) => c.name === "deeplink");
    expect(dispatched).toHaveLength(2);
  });

  it("classifies hypothesis as confirmed when a crash event appears", async () => {
    const backend = new RecordingBackend();

    // Pre-stage events keyed by the session ids the backend will mint.
    // We can't predict them, so override dispatch to populate the queue.
    const dispatch = async (h: Hypothesis, envId: string) => {
      const sess = await backend.spawn({ envId, argv: ["payload", h.id] });
      if (h.id === "h1") {
        backend.enqueueEvents(sess.sessionId, [
          { ts: 1, kind: "crash", payload: { signal: "SIGSEGV" } },
        ]);
      } else {
        backend.enqueueEvents(sess.sessionId, [{ ts: 1, kind: "logcat", payload: { line: "ok" } }]);
      }
      return sess;
    };

    const results = await runHypotheses({
      projectId: "p",
      envId: "e1",
      hypotheses: [mkHypo({ id: "h1" }), mkHypo({ id: "h2" })],
      backend,
      dispatch,
    });

    const h1 = results.find((r) => r.hypothesis.id === "h1")!;
    const h2 = results.find((r) => r.hypothesis.id === "h2")!;
    expect(h1.updated.status).toBe("confirmed");
    expect(h1.updated.evidence?.crashSignal).toBe("SIGSEGV");
    expect(h2.updated.status).toBe("refuted");
    expect(h2.updated.refutationReason).toMatch(/no crash/);
  });

  it("classifies as confirmed when an expectedEvents pattern matches", async () => {
    const backend = new RecordingBackend();
    const dispatch = async (h: Hypothesis, envId: string) => {
      const sess = await backend.spawn({ envId, argv: ["x"] });
      const events: DebugEvent[] =
        h.id === "h1"
          ? [
              {
                ts: 5,
                kind: "frida_hook",
                stack: [{ symbol: "WebView.loadUrl" }, { symbol: "Activity.onCreate" }],
              },
            ]
          : [{ ts: 5, kind: "logcat" }];
      backend.enqueueEvents(sess.sessionId, events);
      return sess;
    };

    const results = await runHypotheses({
      projectId: "p",
      envId: "e1",
      hypotheses: [mkHypo({ id: "h1" }), mkHypo({ id: "h2" })],
      backend,
      dispatch,
      expectedEvents: [{ kind: "frida_hook", stack: [{ symbol: "WebView.loadUrl" }] }],
    });

    expect(results.find((r) => r.hypothesis.id === "h1")!.updated.status).toBe("confirmed");
    expect(results.find((r) => r.hypothesis.id === "h2")!.updated.status).toBe("refuted");
  });

  it("classifies as inconclusive when no events are observed", async () => {
    const backend = new RecordingBackend();
    const results = await runHypotheses({
      projectId: "p",
      envId: "e1",
      hypotheses: [mkHypo({ id: "h1" }), mkHypo({ id: "h2" })],
      backend,
    });
    for (const r of results) {
      expect(r.updated.status).toBe("inconclusive");
      expect(r.updated.refutationReason).toMatch(/no debug events/);
    }
  });

  it("each hypothesis writes its trace to a separate JSONL file", async () => {
    const backend = new RecordingBackend();
    const dispatch = async (h: Hypothesis, envId: string) => {
      const sess = await backend.spawn({ envId, argv: ["x"] });
      backend.enqueueEvents(sess.sessionId, [{ ts: 1, kind: "syscall", payload: { name: h.id } }]);
      return sess;
    };
    const results = await runHypotheses({
      projectId: "p",
      envId: "e1",
      hypotheses: [mkHypo({ id: "h1" }), mkHypo({ id: "h2" })],
      backend,
      dispatch,
    });
    for (const r of results) {
      const tape = readTape("p", r.traceRunId);
      expect(tape.length).toBeGreaterThan(0);
    }
    // Distinct trace files.
    const traceIds = new Set(results.map((r) => r.traceRunId));
    expect(traceIds.size).toBe(2);
  });

  it("recovers from a dispatch error → inconclusive with reason", async () => {
    const backend = new RecordingBackend();
    let calls = 0;
    const dispatch = async (h: Hypothesis, envId: string) => {
      calls++;
      if (calls === 1) throw new Error("boom");
      return backend.spawn({ envId, argv: [h.id] });
    };
    const results = await runHypotheses({
      projectId: "p",
      envId: "e1",
      hypotheses: [mkHypo({ id: "h1" }), mkHypo({ id: "h2" })],
      backend,
      dispatch,
    });
    expect(results[0].updated.status).toBe("inconclusive");
    expect(results[0].updated.refutationReason).toMatch(/dispatch error: boom/);
    // The second hypothesis still ran.
    expect(results[1].hypothesis.id).toBe("h2");
  });
});

describe("persistPocFromConfirmedHypothesis", () => {
  it("writes a poc KB entry under proposed/", () => {
    const hypothesis: Hypothesis = {
      ...mkHypo({ id: "h-poc" }),
      status: "confirmed",
      preconditions: ["WebView with JS bridge", "Deeplink reachable from any app"],
    };
    persistPocFromConfirmedHypothesis({
      hypothesis,
      vulnSlug: "apk-webview-jsinterface",
      techTags: ["apk-jadx", "apk-webview"],
      finding: { title: "JS bridge RCE", description: "The bridge is reachable from a deeplink." },
    });
    const stored = kbGet("poc", "poc-h-poc");
    expect(stored).not.toBeNull();
    expect(stored?.title).toMatch(/PoC: JS bridge RCE/);
    expect(stored?.body).toMatch(/Deeplink reachable from any app/);
    expect(stored?.vulnSlugs).toEqual(["apk-webview-jsinterface"]);
  });

  it("refuses to persist a non-confirmed hypothesis", () => {
    const hypothesis: Hypothesis = { ...mkHypo({ id: "h" }), status: "refuted" };
    expect(() =>
      persistPocFromConfirmedHypothesis({
        hypothesis,
        vulnSlug: "x",
        techTags: [],
        finding: { title: "x", description: "x" },
      }),
    ).toThrow(/non-confirmed/);
  });
});
