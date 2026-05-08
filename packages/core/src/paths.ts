import path from "node:path";

export function getDataRoot(): string {
  return process.env.DEEPSEC_DATA_ROOT || "data";
}

// Reject empty, '.', '..', absolute paths, null bytes, and any path
// separator. Used at every entry point that joins user-supplied segments
// onto a per-project mirror so a `../`-laced projectId/runId can't escape
// the mirror or clobber a sibling project's files.
export function assertSafeSegment(name: string, label = "segment"): void {
  if (typeof name !== "string" || name.length === 0) {
    throw new Error(`Invalid ${label}: must be a non-empty string`);
  }
  if (name === "." || name === "..") {
    throw new Error(`Invalid ${label}: ${JSON.stringify(name)}`);
  }
  if (name.includes("\0")) {
    throw new Error(`Invalid ${label}: contains null byte`);
  }
  if (name.includes("/") || name.includes("\\")) {
    throw new Error(`Invalid ${label}: contains path separator`);
  }
  if (path.isAbsolute(name)) {
    throw new Error(`Invalid ${label}: must not be absolute`);
  }
}

// FilePath is a relative path under a project root that may contain
// forward-slash directory separators (record paths come from glob output).
// We allow `/` between segments but still reject `..` components, absolute
// paths, null bytes, and backslashes (which would otherwise be folded into
// path separators on Windows).
export function assertSafeFilePath(filePath: string): void {
  if (typeof filePath !== "string" || filePath.length === 0) {
    throw new Error("Invalid filePath: must be a non-empty string");
  }
  if (filePath.includes("\0")) {
    throw new Error("Invalid filePath: contains null byte");
  }
  if (filePath.includes("\\")) {
    throw new Error("Invalid filePath: contains backslash");
  }
  if (path.isAbsolute(filePath)) {
    throw new Error("Invalid filePath: must not be absolute");
  }
  for (const part of filePath.split("/")) {
    if (part === "" || part === "." || part === "..") {
      throw new Error(`Invalid filePath: contains "${part}" segment`);
    }
  }
}

export function dataDir(projectId: string): string {
  assertSafeSegment(projectId, "projectId");
  return path.join(getDataRoot(), projectId);
}

export function projectConfigPath(projectId: string): string {
  return path.join(dataDir(projectId), "project.json");
}

// --- File records (permanent per-file mirror) ---

export function filesDir(projectId: string): string {
  return path.join(dataDir(projectId), "files");
}

export function fileRecordPath(projectId: string, filePath: string): string {
  assertSafeFilePath(filePath);
  return path.join(filesDir(projectId), filePath + ".json");
}

// --- Runs (lightweight metadata) ---

export function runsDir(projectId: string): string {
  return path.join(dataDir(projectId), "runs");
}

export function runMetaPath(projectId: string, runId: string): string {
  assertSafeSegment(runId, "runId");
  return path.join(runsDir(projectId), runId + ".json");
}

// --- Reports ---

export function reportsDir(projectId: string): string {
  return path.join(dataDir(projectId), "reports");
}

export function reportJsonPath(projectId: string, runId?: string): string {
  if (runId !== undefined) assertSafeSegment(runId, "runId");
  const name = runId ? `report-${runId}.json` : "report.json";
  return path.join(reportsDir(projectId), name);
}

export function reportMdPath(projectId: string, runId?: string): string {
  if (runId !== undefined) assertSafeSegment(runId, "runId");
  const name = runId ? `report-${runId}.md` : "report.md";
  return path.join(reportsDir(projectId), name);
}

export function reportCsvPath(projectId: string, runId?: string): string {
  if (runId !== undefined) assertSafeSegment(runId, "runId");
  const name = runId ? `report-${runId}.csv` : "report.csv";
  return path.join(reportsDir(projectId), name);
}

// --- APK / binary analysis paths ---

/** Where the APK unpack pipeline writes virtual source trees, keyed by sha256. */
export function unpackedDir(projectId: string, apkSha256?: string): string {
  const base = path.join(dataDir(projectId), "unpacked");
  if (apkSha256 === undefined) return base;
  assertSafeSegment(apkSha256, "apkSha256");
  return path.join(base, apkSha256);
}

/** JADX / smali decompilation output directory (per-APK). */
export function smaliDir(projectId: string, apkSha256?: string): string {
  const base = path.join(dataDir(projectId), "smali");
  if (apkSha256 === undefined) return base;
  assertSafeSegment(apkSha256, "apkSha256");
  return path.join(base, apkSha256);
}

/** RuntimeEnv records (one JSON per env). */
export function envsDir(projectId: string): string {
  return path.join(dataDir(projectId), "envs");
}

export function envRecordPath(projectId: string, envId: string): string {
  assertSafeSegment(envId, "envId");
  return path.join(envsDir(projectId), envId + ".json");
}

/** DebugEvent JSONL traces (one file per dynamic-validation run). */
export function tracesDir(projectId: string): string {
  return path.join(dataDir(projectId), "traces");
}

export function tracePath(projectId: string, runId: string): string {
  assertSafeSegment(runId, "runId");
  return path.join(tracesDir(projectId), runId + ".jsonl");
}

// --- Knowledge base ---

/** Cross-project knowledge base root (under data/_kb/). The leading
 * underscore is reserved — assertSafeSegment forbids slashes/separators
 * but `_kb` itself is valid. */
export function kbDir(): string {
  return path.join(getDataRoot(), "_kb");
}

export function kbKindDir(kind: string): string {
  assertSafeSegment(kind, "kbKind");
  return path.join(kbDir(), kind);
}

export function kbEntryPath(kind: string, id: string): string {
  assertSafeSegment(id, "kbEntryId");
  return path.join(kbKindDir(kind), id + ".json");
}

/** Project-scoped KB overrides (live next to the project's data dir). */
export function kbProjectDir(projectId: string): string {
  return path.join(dataDir(projectId), "kb");
}
