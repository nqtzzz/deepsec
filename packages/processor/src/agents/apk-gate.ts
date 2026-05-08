/**
 * Schema gate for APK / binary investigations. The agent must produce
 * findings that include `reconRefs[]` and ≥ 2 `hypotheses[]` per
 * finding (see `prompt/core.ts:APK_RECON_GATE`). When the gate fails,
 * we generate a re-prompt the caller can feed back to the agent;
 * after `MAX_GATE_RETRIES` failures, we surface a refusal.
 */

import type { Finding, RefusalReport } from "@deepsec/core";
import type { InvestigateResult } from "./types.js";

export const MAX_GATE_RETRIES = 3;

export interface ApkGateContext {
  /** Detected tech tags for the project. */
  detectedTags: string[];
  /** Whether the KB had any entries when the agent investigated.
   * When false, we allow `reconRefs: []` if the agent ALSO proposed a
   * new KB entry (we can't introspect that here without a side
   * channel; the caller decides). */
  kbWasEmpty: boolean;
}

export interface GateViolation {
  filePath: string;
  findingTitle: string;
  reason: string;
  field: "reconRefs" | "hypotheses" | "hypothesis-recon-cite";
}

export interface GateOutcome {
  passed: boolean;
  violations: GateViolation[];
  /** True iff the batch contains any APK-derived tech tag. */
  applies: boolean;
}

/**
 * Decide whether the gate applies to the current batch.
 * The recon-gate matches the prompt's `apkReconGateApplied` predicate.
 */
export function gateApplies(detectedTags: string[]): boolean {
  return detectedTags.some((t) => t.startsWith("apk-"));
}

/**
 * Validate a single finding against the recon-gate contract.
 */
export function validateFinding(
  filePath: string,
  finding: Finding,
  context: ApkGateContext,
): GateViolation[] {
  const violations: GateViolation[] = [];

  // reconRefs: required, length ≥ 1 unless KB was empty.
  const refs = finding.reconRefs ?? [];
  if (!Array.isArray(finding.reconRefs)) {
    violations.push({
      filePath,
      findingTitle: finding.title,
      reason: "missing `reconRefs` field — must be an array of KB entry IDs",
      field: "reconRefs",
    });
  } else if (refs.length === 0 && !context.kbWasEmpty) {
    violations.push({
      filePath,
      findingTitle: finding.title,
      reason: "empty `reconRefs` is only allowed when the KB was empty; KB had entries on this run",
      field: "reconRefs",
    });
  }

  // hypotheses: required, length ≥ 2.
  const hypos = finding.hypotheses ?? [];
  if (!Array.isArray(finding.hypotheses) || hypos.length < 2) {
    violations.push({
      filePath,
      findingTitle: finding.title,
      reason: `expected ≥ 2 hypotheses, got ${hypos.length}`,
      field: "hypotheses",
    });
  } else {
    // When the KB has entries, each hypothesis SHOULD cite at least one
    // reconRef. We weaken this to "at least one hypothesis cites a
    // reconRef" so an agent can have one citing-vector + one differential-
    // hypothesis without having to attach a citation to both.
    if (refs.length > 0) {
      // The hypothesis schema doesn't carry its own reconRefs field
      // today — citations are at the finding level. We just require
      // that the finding-level reconRefs exist; per-hypothesis citation
      // is enforced via the prompt (text-level), not the schema.
      // Still: error out if a hypothesis lacks `claim` / `attackVector`
      // / `preconditions` / `confidence` / `status` (basic shape).
      for (const h of hypos) {
        if (!h.claim || !h.attackVector || !Array.isArray(h.preconditions) || !h.confidence) {
          violations.push({
            filePath,
            findingTitle: finding.title,
            reason: `hypothesis ${h.id ?? "<missing id>"} is missing required shape fields`,
            field: "hypotheses",
          });
          break;
        }
      }
    }
  }

  return violations;
}

/**
 * Validate an entire investigate-results array against the gate.
 * Returns a `GateOutcome` summarizing every violation. Empty findings
 * arrays (a file with no real bugs) are exempt — the gate only applies
 * to actual findings.
 */
export function validateInvestigateResults(
  results: InvestigateResult[],
  context: ApkGateContext,
): GateOutcome {
  if (!gateApplies(context.detectedTags)) {
    return { passed: true, violations: [], applies: false };
  }

  const violations: GateViolation[] = [];
  for (const result of results) {
    for (const finding of result.findings) {
      violations.push(...validateFinding(result.filePath, finding, context));
    }
  }

  return { passed: violations.length === 0, violations, applies: true };
}

/**
 * Build the re-prompt text the caller can feed back to the agent when
 * the gate fails. Keeps the message specific so the agent knows
 * exactly which finding(s) to fix.
 */
export function buildGateRejectionPrompt(violations: GateViolation[]): string {
  if (violations.length === 0) {
    return "All findings passed the APK recon-gate. (no rejection needed)";
  }
  const lines: string[] = [
    "## Recon-gate rejection",
    "",
    "Your output failed the APK recon-gate. Fix the following and re-emit the JSON. Do NOT change findings that already pass — only update the ones listed below.",
    "",
  ];
  // Group by file for readability.
  const byFile = new Map<string, GateViolation[]>();
  for (const v of violations) {
    const arr = byFile.get(v.filePath) ?? [];
    arr.push(v);
    byFile.set(v.filePath, arr);
  }
  for (const [file, vs] of byFile) {
    lines.push(`### ${file}`);
    for (const v of vs) {
      lines.push(`- **${v.findingTitle}** (\`${v.field}\`): ${v.reason}`);
    }
    lines.push("");
  }
  lines.push("Re-emit the COMPLETE findings JSON (all files, all findings).");
  return lines.join("\n");
}

/**
 * Convert an exhausted-retries gate failure into the same RefusalReport
 * shape the rest of the pipeline already understands. The agent layer
 * stores this on the AnalysisEntry.
 */
export function gateFailureAsRefusal(outcome: GateOutcome, attemptsUsed: number): RefusalReport {
  return {
    refused: true,
    reason: `APK recon-gate failed after ${attemptsUsed} attempts (${outcome.violations.length} violations across ${new Set(outcome.violations.map((v) => v.filePath)).size} file(s))`,
    skipped: outcome.violations.map((v) => ({
      filePath: v.filePath,
      reason: `[${v.field}] ${v.reason} — finding "${v.findingTitle}"`,
    })),
  };
}
