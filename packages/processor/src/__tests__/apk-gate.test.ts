import type { Finding, Hypothesis } from "@deepsec/core";
import { describe, expect, it } from "vitest";
import {
  buildGateRejectionPrompt,
  gateApplies,
  gateFailureAsRefusal,
  validateFinding,
  validateInvestigateResults,
} from "../agents/apk-gate.js";

function mkFinding(over: Partial<Finding> = {}): Finding {
  return {
    severity: "HIGH",
    vulnSlug: "apk-webview-jsinterface",
    title: "JS bridge RCE",
    description: "...",
    lineNumbers: [42],
    recommendation: "remove addJavascriptInterface",
    confidence: "high",
    ...over,
  };
}

function mkHypo(id: string, over: Partial<Hypothesis> = {}): Hypothesis {
  return {
    id,
    claim: "claim",
    attackVector: "deeplink → loadUrl",
    preconditions: ["exported activity"],
    payloadSpec: { kind: "deeplink" },
    status: "pending",
    confidence: "high",
    ...over,
  };
}

describe("gateApplies", () => {
  it("returns true when any apk-* tag is present", () => {
    expect(gateApplies(["nextjs", "apk-jadx"])).toBe(true);
    expect(gateApplies(["apk-unpacked"])).toBe(true);
  });

  it("returns false on a source-only batch", () => {
    expect(gateApplies(["nextjs", "react"])).toBe(false);
    expect(gateApplies([])).toBe(false);
  });
});

describe("validateFinding", () => {
  const ctx = { detectedTags: ["apk-jadx"], kbWasEmpty: false };

  it("passes when reconRefs has ≥1 entry and hypotheses has ≥2", () => {
    const finding = mkFinding({
      reconRefs: ["webview-rce"],
      hypotheses: [mkHypo("h1"), mkHypo("h2")],
    });
    expect(validateFinding("a.java", finding, ctx)).toEqual([]);
  });

  it("flags missing reconRefs", () => {
    const finding = mkFinding({ hypotheses: [mkHypo("h1"), mkHypo("h2")] });
    const v = validateFinding("a.java", finding, ctx);
    expect(v.some((x) => x.field === "reconRefs")).toBe(true);
  });

  it("allows empty reconRefs when KB was empty", () => {
    const finding = mkFinding({
      reconRefs: [],
      hypotheses: [mkHypo("h1"), mkHypo("h2")],
    });
    const v = validateFinding("a.java", finding, { detectedTags: ["apk-jadx"], kbWasEmpty: true });
    expect(v.filter((x) => x.field === "reconRefs")).toHaveLength(0);
  });

  it("flags fewer than 2 hypotheses", () => {
    const finding = mkFinding({
      reconRefs: ["x"],
      hypotheses: [mkHypo("h1")],
    });
    const v = validateFinding("a.java", finding, ctx);
    expect(v.some((x) => x.field === "hypotheses")).toBe(true);
  });

  it("flags hypotheses missing required shape fields", () => {
    const malformed = {
      id: "h1",
      claim: "",
      attackVector: "",
      preconditions: [],
      confidence: "high",
      status: "pending",
    } as Hypothesis;
    const finding = mkFinding({
      reconRefs: ["x"],
      hypotheses: [malformed, mkHypo("h2")],
    });
    const v = validateFinding("a.java", finding, ctx);
    expect(v.some((x) => x.field === "hypotheses")).toBe(true);
  });
});

describe("validateInvestigateResults", () => {
  it("returns applies:false on a non-APK batch", () => {
    const out = validateInvestigateResults([{ filePath: "x.ts", findings: [mkFinding()] }], {
      detectedTags: ["nextjs"],
      kbWasEmpty: true,
    });
    expect(out.applies).toBe(false);
    expect(out.passed).toBe(true);
  });

  it("returns passed:true when ALL findings pass on an APK batch", () => {
    const out = validateInvestigateResults(
      [
        {
          filePath: "a.java",
          findings: [mkFinding({ reconRefs: ["x"], hypotheses: [mkHypo("h1"), mkHypo("h2")] })],
        },
      ],
      { detectedTags: ["apk-jadx"], kbWasEmpty: false },
    );
    expect(out.applies).toBe(true);
    expect(out.passed).toBe(true);
    expect(out.violations).toEqual([]);
  });

  it("collects violations from multiple files", () => {
    const out = validateInvestigateResults(
      [
        { filePath: "a.java", findings: [mkFinding({ reconRefs: ["x"] })] }, // missing hypotheses
        {
          filePath: "b.java",
          findings: [
            mkFinding({ hypotheses: [mkHypo("h1"), mkHypo("h2")] }), // missing reconRefs
          ],
        },
      ],
      { detectedTags: ["apk-jadx"], kbWasEmpty: false },
    );
    expect(out.passed).toBe(false);
    expect(out.violations.length).toBeGreaterThanOrEqual(2);
    const files = new Set(out.violations.map((v) => v.filePath));
    expect(files).toEqual(new Set(["a.java", "b.java"]));
  });

  it("ignores files with empty findings arrays", () => {
    const out = validateInvestigateResults([{ filePath: "clean.java", findings: [] }], {
      detectedTags: ["apk-jadx"],
      kbWasEmpty: false,
    });
    expect(out.passed).toBe(true);
  });
});

describe("buildGateRejectionPrompt", () => {
  it("emits a structured rejection grouped by file", () => {
    const text = buildGateRejectionPrompt([
      {
        filePath: "a.java",
        findingTitle: "RCE",
        reason: "no hypotheses",
        field: "hypotheses",
      },
      {
        filePath: "a.java",
        findingTitle: "RCE",
        reason: "no recon refs",
        field: "reconRefs",
      },
      {
        filePath: "b.java",
        findingTitle: "Other",
        reason: "no hypotheses",
        field: "hypotheses",
      },
    ]);
    expect(text).toMatch(/Recon-gate rejection/);
    expect(text).toMatch(/### a\.java/);
    expect(text).toMatch(/### b\.java/);
    expect(text).toMatch(/no recon refs/);
    expect(text).toMatch(/Re-emit the COMPLETE findings JSON/);
  });

  it("returns a no-op message when there are no violations", () => {
    expect(buildGateRejectionPrompt([])).toMatch(/passed the APK recon-gate/);
  });
});

describe("gateFailureAsRefusal", () => {
  it("converts violations into a RefusalReport shape", () => {
    const refusal = gateFailureAsRefusal(
      {
        passed: false,
        applies: true,
        violations: [
          { filePath: "a.java", findingTitle: "X", reason: "no hypotheses", field: "hypotheses" },
          { filePath: "b.java", findingTitle: "Y", reason: "no refs", field: "reconRefs" },
        ],
      },
      3,
    );
    expect(refusal.refused).toBe(true);
    expect(refusal.reason).toMatch(/3 attempts/);
    expect(refusal.skipped).toHaveLength(2);
    expect(refusal.skipped?.[0].filePath).toBe("a.java");
  });
});
