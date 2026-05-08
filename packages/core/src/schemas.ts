import { z } from "zod";

export const candidateMatchSchema = z.object({
  vulnSlug: z.string(),
  lineNumbers: z.array(z.number()),
  snippet: z.string(),
  matchedPattern: z.string(),
});

// --- Binary / APK / hypothesis schemas ---

export const stackFrameSchema = z.object({
  symbol: z.string().optional(),
  file: z.string().optional(),
  line: z.number().optional(),
  addr: z.string().optional(),
});

export const debugEventKindSchema = z.enum([
  "syscall",
  "signal",
  "lib_load",
  "breakpoint",
  "crash",
  "asan",
  "ubsan",
  "tsan",
  "net_connect",
  "fs_open",
  "exec",
  "frida_hook",
  "stdout",
  "stderr",
  "logcat",
]);

export const debugEventSchema = z.object({
  ts: z.number(),
  kind: debugEventKindSchema,
  pid: z.number().optional(),
  payload: z.record(z.unknown()).optional(),
  stack: z.array(stackFrameSchema).optional(),
  registers: z.record(z.string()).optional(),
});

export const evidenceSchema = z.object({
  debugEvents: z.array(z.string()).optional(),
  crashSignal: z.string().optional(),
  asanReport: z.string().optional(),
  pocArtifact: z.string().optional(),
  snapshotId: z.string().optional(),
});

export const hypothesisSchema = z.object({
  id: z.string(),
  claim: z.string(),
  attackVector: z.string(),
  preconditions: z.array(z.string()),
  payloadSpec: z
    .object({
      kind: z.enum(["intent", "deeplink", "ipc", "network", "file", "other"]),
      generator: z.enum(["mutation", "templated", "differential", "manual"]).optional(),
      seedHash: z.string().optional(),
    })
    .optional(),
  envId: z.string().optional(),
  status: z.enum(["pending", "running", "confirmed", "refuted", "inconclusive"]),
  evidence: evidenceSchema.optional(),
  confidence: z.enum(["high", "medium", "low"]),
  refutationReason: z.string().optional(),
});

export const binaryArtifactSchema = z.object({
  apkSha256: z.string(),
  packageName: z.string().optional(),
  versionCode: z.string().optional(),
  versionName: z.string().optional(),
  abis: z.array(z.string()).optional(),
  unpackedAt: z.string().optional(),
});

export const attackSurfaceSchema = z.object({
  kind: z.enum([
    "activity",
    "service",
    "receiver",
    "provider",
    "deeplink",
    "intent-filter",
    "native-lib",
    "jni-method",
    "webview",
    "other",
  ]),
  name: z.string(),
  exported: z.boolean(),
  permission: z.string().optional(),
  details: z.record(z.union([z.string(), z.array(z.string())]).optional()).optional(),
});

export const kbEntrySchema = z.object({
  id: z.string(),
  kind: z.enum(["attack", "vector", "surface", "validation", "poc"]),
  title: z.string(),
  body: z.string(),
  vulnSlugs: z.array(z.string()),
  techTags: z.array(z.string()),
  preconditions: z.array(z.string()).optional(),
  reproSteps: z.array(z.string()).optional(),
  payloadTemplate: z.string().optional(),
  expectedEvents: z.array(debugEventSchema.partial()).optional(),
  references: z
    .array(
      z.object({
        cve: z.string().optional(),
        advisory: z.string().optional(),
        commit: z.string().optional(),
        url: z.string().optional(),
      }),
    )
    .optional(),
  source: z.enum(["human", "agent", "import"]),
  reviewedBy: z.string().optional(),
  createdAt: z.string(),
  updatedAt: z.string().optional(),
});

export const runtimeEnvSchema = z.object({
  id: z.string(),
  kind: z.enum(["emulator", "frida-device", "firecracker", "docker", "qemu"]),
  arch: z.enum(["x86_64", "arm64", "armv7", "mips"]),
  baseImage: z.string(),
  toolchain: z.array(z.string()),
  network: z.enum(["none", "egress-allowlist", "loopback-only"]),
  seccomp: z.enum(["strict", "default", "permissive"]),
  capabilities: z.array(z.string()).optional(),
  snapshot: z.string().optional(),
  ttlSec: z.number(),
  createdAt: z.string(),
});

export const revalidationSchema = z.object({
  // "accepted-risk" is a manual marker (the agent never produces it): the
  // finding is a real true-positive, but the team has consciously chosen to
  // live with it — see the "accepted risks" section in the project README.
  // Treated like "false-positive" for PR-comment / report-default filtering.
  verdict: z.enum(["true-positive", "false-positive", "fixed", "uncertain", "accepted-risk"]),
  reasoning: z.string(),
  adjustedSeverity: z.enum(["CRITICAL", "HIGH", "MEDIUM", "HIGH_BUG", "BUG", "LOW"]).optional(),
  revalidatedAt: z.string(),
  runId: z.string(),
  model: z.string(),
});

export const findingSchema = z.object({
  severity: z.enum(["CRITICAL", "HIGH", "MEDIUM", "HIGH_BUG", "BUG", "LOW"]),
  vulnSlug: z.string(),
  title: z.string(),
  description: z.string(),
  lineNumbers: z.array(z.number()),
  recommendation: z.string(),
  confidence: z.enum(["high", "medium", "low"]),
  triage: z
    .object({
      priority: z.enum(["P0", "P1", "P2", "skip"]),
      exploitability: z.enum(["trivial", "moderate", "difficult"]),
      impact: z.enum(["critical", "high", "medium", "low"]),
      reasoning: z.string(),
      triagedAt: z.string(),
      model: z.string(),
    })
    .optional(),
  revalidation: revalidationSchema.optional(),
  producedByRunId: z.string().optional(),
  /** APK / binary pipeline: bug hypotheses produced by forced-recon. */
  hypotheses: z.array(hypothesisSchema).optional(),
  /** APK / binary pipeline: KB entry IDs the agent consulted. */
  reconRefs: z.array(z.string()).optional(),
  /** APK / binary pipeline: evidence pointers for dynamic validation. */
  evidence: evidenceSchema.optional(),
});

export const refusalReportSchema = z.object({
  refused: z.boolean(),
  reason: z.string().optional(),
  skipped: z
    .array(
      z.object({
        filePath: z.string().optional(),
        reason: z.string(),
      }),
    )
    .optional(),
  raw: z.string().optional(),
});

export const analysisEntrySchema = z.object({
  runId: z.string(),
  investigatedAt: z.string(),
  durationMs: z.number(),
  durationApiMs: z.number().optional(),
  agentType: z.string(),
  model: z.string(),
  modelConfig: z.record(z.unknown()),
  agentSessionId: z.string().optional(),
  findingCount: z.number(),
  numTurns: z.number().optional(),
  /**
   * "process" (default) = investigation run; "revalidate" = revalidation
   * pass. Optional for backward compat with entries written before the
   * field existed.
   */
  phase: z.enum(["process", "revalidate"]).optional(),
  costUsd: z.number().optional(),
  usage: z
    .object({
      inputTokens: z.number(),
      outputTokens: z.number(),
      cacheReadInputTokens: z.number(),
      cacheCreationInputTokens: z.number(),
    })
    .optional(),
  refusal: refusalReportSchema.optional(),
  /**
   * Tail of codex CLI stderr captured by our wrapper when an investigation
   * produced 0 output tokens (gateway soft-fail / silent failure). Used
   * for forensic debugging; truncated to ~3000 chars.
   */
  codexStderr: z.string().optional(),
  /**
   * The `--reinvestigate <N>` value the run was started with — wave marker
   * used for idempotency: re-running with the same N skips files already
   * carrying this marker for the same agent.
   */
  reinvestigateMarker: z.number().optional(),
});

export const fileRecordSchema = z.object({
  filePath: z.string(),
  projectId: z.string(),
  candidates: z.array(candidateMatchSchema),
  lastScannedAt: z.string(),
  lastScannedRunId: z.string(),
  fileHash: z.string(),
  findings: z.array(findingSchema),
  analysisHistory: z.array(analysisEntrySchema),
  gitInfo: z
    .object({
      recentCommitters: z.array(
        z.object({
          name: z.string(),
          email: z.string(),
          date: z.string(),
        }),
      ),
      enrichedAt: z.string(),
      ownership: z
        .object({
          contributors: z.array(
            z.object({
              email: z.string(),
              name: z.string(),
              github_username: z.string(),
              score: z.number(),
              context: z.string(),
              last_contrib: z.string(),
            }),
          ),
          escalationTeams: z.array(
            z.object({
              name: z.string(),
              slug: z.string(),
              source: z.string(),
              escalation_path_id: z.string(),
              slack_channel_id: z.string().nullable(),
              manager: z.object({
                email: z.string(),
                slack_user_id: z.string(),
              }),
              current_oncall: z.object({
                name: z.string(),
                email: z.string(),
                slack_user_id: z.string(),
                github_username: z.string(),
              }),
            }),
          ),
          approvers: z.array(
            z.object({
              owner: z.string(),
              owner_type: z.string(),
              pattern: z.string().nullable(),
              is_primary: z.boolean(),
              is_direct: z.boolean(),
            }),
          ),
          fetchedAt: z.string(),
        })
        .optional(),
    })
    .optional(),
  /** APK / binary pipeline: origin binary metadata when this file came from
   * an unpacked APK. Absent for regular source files. */
  binaryArtifact: binaryArtifactSchema.optional(),
  /** APK / binary pipeline: extracted attack-surface entries (e.g. exported
   * components from AndroidManifest.xml). */
  surface: z.array(attackSurfaceSchema).optional(),
  status: z.enum(["pending", "processing", "analyzed", "error"]),
  lockedByRunId: z.string().optional(),
  lockedAt: z.string().optional(),
});

export const runMetaSchema = z.object({
  runId: z.string(),
  projectId: z.string(),
  rootPath: z.string(),
  createdAt: z.string(),
  completedAt: z.string().optional(),
  type: z.enum(["scan", "process", "revalidate"]),
  phase: z.enum(["running", "done", "error"]),
  scannerConfig: z
    .object({
      matcherSlugs: z.array(z.string()),
      mode: z.enum(["full", "files"]).optional(),
      source: z.string().optional(),
      fileCount: z.number().optional(),
    })
    .optional(),
  processorConfig: z
    .object({
      agentType: z.string(),
      model: z.string(),
      modelConfig: z.record(z.unknown()),
      invocationMode: z.enum(["scan", "direct"]).optional(),
      source: z.string().optional(),
    })
    .optional(),
  stats: z.object({
    filesScanned: z.number().optional(),
    candidatesFound: z.number().optional(),
    filesProcessed: z.number().optional(),
    findingsCount: z.number().optional(),
    totalCostUsd: z.number().optional(),
    totalInputTokens: z.number().optional(),
    totalOutputTokens: z.number().optional(),
    totalDurationMs: z.number().optional(),
    findingsRevalidated: z.number().optional(),
    truePositives: z.number().optional(),
    falsePositives: z.number().optional(),
    fixed: z.number().optional(),
    uncertain: z.number().optional(),
  }),
});

export const projectConfigSchema = z.object({
  projectId: z.string(),
  rootPath: z.string(),
  createdAt: z.string(),
  githubUrl: z.string().optional(),
});
