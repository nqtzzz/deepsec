/**
 * APK unpack pipeline.
 *
 * Detects an APK file (by magic bytes / .apk extension), shells out to
 * `apktool` for resources + smali, optionally runs `jadx` for Java
 * decompilation, and writes the result under
 * `data/<projectId>/unpacked/<sha256>/` so the rest of the scanner can
 * treat the unpacked tree as ordinary source files.
 *
 * The actual toolchain (apktool / jadx / unzip / aapt) is dependency-
 * injected via the `Toolchain` interface so tests can stub it without
 * spawning subprocesses.
 */

import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import {
  type AttackSurface,
  assertSafeSegment,
  type BinaryArtifact,
  unpackedDir as unpackedDirHelper,
} from "@deepsec/core";

const APK_MAGIC = Buffer.from([0x50, 0x4b, 0x03, 0x04]); // PK\x03\x04 (ZIP)

export interface Toolchain {
  /** Decode an APK with apktool: resources + smali. */
  apktool(args: { apkPath: string; outDir: string }): { ok: boolean; stderr?: string };
  /** Decompile DEX to Java with JADX. Optional — failures are non-fatal. */
  jadx?: (args: { apkPath: string; outDir: string }) => { ok: boolean; stderr?: string };
  /** Read AndroidManifest.xml + a few other top-level files via aapt2. */
  aaptDump?: (args: { apkPath: string }) => { ok: boolean; stdout?: string; stderr?: string };
}

export interface UnpackResult {
  apkSha256: string;
  unpackedRoot: string;
  artifact: BinaryArtifact;
  /** Files written under unpackedRoot, relative POSIX paths. */
  emittedFiles: string[];
  surface: AttackSurface[];
  warnings: string[];
}

/** Quick magic-byte check; cheap, used to gate the pipeline. */
export function isApkFile(filePath: string): boolean {
  if (!filePath.toLowerCase().endsWith(".apk")) return false;
  try {
    const fd = fs.openSync(filePath, "r");
    try {
      const buf = Buffer.alloc(4);
      fs.readSync(fd, buf, 0, 4, 0);
      return buf.equals(APK_MAGIC);
    } finally {
      fs.closeSync(fd);
    }
  } catch {
    return false;
  }
}

/** Streaming sha256 over the original APK blob. Stable cache key. */
export function hashApk(filePath: string): string {
  const hash = crypto.createHash("sha256");
  const buf = fs.readFileSync(filePath);
  hash.update(buf);
  return hash.digest("hex");
}

/** The default toolchain: spawnSync into apktool / jadx / aapt. */
export function defaultToolchain(): Toolchain {
  return {
    apktool: ({ apkPath, outDir }) => {
      const r = spawnSync("apktool", ["d", "-f", "-o", outDir, apkPath], {
        encoding: "utf-8",
        stdio: ["ignore", "pipe", "pipe"],
        timeout: 5 * 60_000,
      });
      return { ok: r.status === 0, stderr: r.stderr ?? undefined };
    },
    jadx: ({ apkPath, outDir }) => {
      const r = spawnSync("jadx", ["-d", outDir, "--no-res", "-q", apkPath], {
        encoding: "utf-8",
        stdio: ["ignore", "pipe", "pipe"],
        timeout: 10 * 60_000,
      });
      // jadx exits non-zero on partial success — accept any output dir
      // that has class files.
      return { ok: fs.existsSync(outDir), stderr: r.stderr ?? undefined };
    },
    aaptDump: ({ apkPath }) => {
      const r = spawnSync("aapt2", ["dump", "badging", apkPath], {
        encoding: "utf-8",
        stdio: ["ignore", "pipe", "pipe"],
        timeout: 30_000,
      });
      return { ok: r.status === 0, stdout: r.stdout ?? "", stderr: r.stderr ?? undefined };
    },
  };
}

/** Walk a directory, return relative POSIX paths of regular files. */
function walkRel(root: string): string[] {
  const out: string[] = [];
  if (!fs.existsSync(root)) return out;
  const stack: string[] = [root];
  while (stack.length > 0) {
    const dir = stack.pop()!;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const e of entries) {
      const full = path.join(dir, e.name);
      if (e.isDirectory()) {
        stack.push(full);
      } else if (e.isFile()) {
        out.push(path.relative(root, full).split(path.sep).join("/"));
      }
    }
  }
  return out;
}

/**
 * Parse aapt2 badging output for packageName + versionCode/Name. The
 * format is fairly stable; missing fields just stay undefined.
 */
function parseAaptBadging(stdout: string): {
  packageName?: string;
  versionCode?: string;
  versionName?: string;
} {
  const out: { packageName?: string; versionCode?: string; versionName?: string } = {};
  const m = stdout.match(
    /package:\s*name='([^']+)'\s*versionCode='([^']*)'\s*versionName='([^']*)'/,
  );
  if (m) {
    out.packageName = m[1];
    out.versionCode = m[2] || undefined;
    out.versionName = m[3] || undefined;
  }
  return out;
}

/**
 * Extract a coarse attack surface from the AndroidManifest.xml that
 * apktool wrote. Uses regex over the decoded XML — good enough for
 * recon purposes; the matchers do the deep inspection.
 */
export function extractSurfaceFromManifest(manifestXml: string): AttackSurface[] {
  const surface: AttackSurface[] = [];

  const componentRe =
    /<(activity|service|receiver|provider)\b([^>]*)>([\s\S]*?)<\/\1>|<(activity|service|receiver|provider)\b([^>]*)\/>/g;
  let m: RegExpExecArray | null = componentRe.exec(manifestXml);
  while (m !== null) {
    const kindStr = (m[1] ?? m[4])!;
    const attrs = m[2] ?? m[5] ?? "";
    const inner = m[3] ?? "";
    const nameMatch = attrs.match(/android:name="([^"]+)"/);
    const exportedMatch = attrs.match(/android:exported="(true|false)"/);
    const permMatch = attrs.match(/android:permission="([^"]+)"/);
    if (!nameMatch) {
      m = componentRe.exec(manifestXml);
      continue;
    }

    const exportedAttr = exportedMatch?.[1] === "true";
    const hasIntentFilter = /<intent-filter\b/.test(inner);
    // Pre-API-31 implicit export: any component with intent-filter is
    // effectively exported. We mark it as such for surface purposes;
    // matchers can refine.
    const exported = exportedAttr || hasIntentFilter;

    const kind = kindStr as AttackSurface["kind"];
    const surfaceEntry: AttackSurface = {
      kind:
        kind === "activity" || kind === "service" || kind === "receiver" || kind === "provider"
          ? kind
          : "other",
      name: nameMatch[1],
      exported,
      permission: permMatch?.[1],
    };
    surface.push(surfaceEntry);

    // Each <data android:scheme=...> inside an intent-filter is a deeplink.
    const deeplinkRe = /<data\s+([^/]*?)\/>/g;
    let dm: RegExpExecArray | null = deeplinkRe.exec(inner);
    while (dm !== null) {
      const dataAttrs = dm[1];
      const scheme = dataAttrs.match(/android:scheme="([^"]+)"/)?.[1];
      const host = dataAttrs.match(/android:host="([^"]+)"/)?.[1];
      const dpath = dataAttrs.match(/android:path(?:Prefix|Pattern)?="([^"]+)"/)?.[1];
      if (scheme) {
        const details: Record<string, string | string[] | undefined> = { scheme };
        if (host) details.host = host;
        if (dpath) details.path = dpath;
        surface.push({
          kind: "deeplink",
          name: `${scheme}://${host ?? "*"}${dpath ?? ""}`,
          exported: true,
          permission: permMatch?.[1],
          details,
        });
      }
      dm = deeplinkRe.exec(inner);
    }
    m = componentRe.exec(manifestXml);
  }

  return surface;
}

export interface UnpackParams {
  apkPath: string;
  projectId: string;
  /** Override the data root used by `unpackedDir`. Tests inject a tmp dir. */
  destDir?: string;
  toolchain?: Toolchain;
  /** Run JADX in addition to apktool. Defaults to true if jadx is provided. */
  withJadx?: boolean;
  /** Skip work if the destination already has files for this sha. */
  cache?: boolean;
}

/**
 * Unpack an APK to disk. Idempotent: keyed by sha256; re-running with
 * the same APK is a no-op when `cache: true` (default).
 */
export function unpackApk(params: UnpackParams): UnpackResult {
  const { apkPath, projectId, toolchain = defaultToolchain(), cache = true } = params;
  assertSafeSegment(projectId, "projectId");

  if (!fs.existsSync(apkPath)) {
    throw new Error(`APK not found: ${apkPath}`);
  }
  if (!isApkFile(apkPath)) {
    throw new Error(`Not an APK file (bad magic / extension): ${apkPath}`);
  }

  const apkSha256 = hashApk(apkPath);
  const unpackedRoot = params.destDir
    ? path.join(params.destDir, apkSha256)
    : unpackedDirHelper(projectId, apkSha256);

  fs.mkdirSync(unpackedRoot, { recursive: true });

  const warnings: string[] = [];

  // --- apktool (resources + smali + decoded manifest) ---
  const apktoolDir = path.join(unpackedRoot, "apktool");
  if (cache && fs.existsSync(apktoolDir) && walkRel(apktoolDir).length > 0) {
    // skip
  } else {
    const r = toolchain.apktool({ apkPath, outDir: apktoolDir });
    if (!r.ok) {
      warnings.push(`apktool failed: ${(r.stderr ?? "").slice(0, 400)}`);
    }
  }

  // --- jadx (Java decompilation) ---
  const jadxDir = path.join(unpackedRoot, "jadx");
  const wantJadx = params.withJadx ?? Boolean(toolchain.jadx);
  if (wantJadx && toolchain.jadx) {
    if (cache && fs.existsSync(jadxDir) && walkRel(jadxDir).length > 0) {
      // skip
    } else {
      const r = toolchain.jadx({ apkPath, outDir: jadxDir });
      if (!r.ok) {
        warnings.push(
          `jadx failed (decompilation may be partial): ${(r.stderr ?? "").slice(0, 400)}`,
        );
      }
    }
  }

  // --- Manifest + badging metadata ---
  let manifestXml: string | null = null;
  const manifestPath = path.join(apktoolDir, "AndroidManifest.xml");
  if (fs.existsSync(manifestPath)) {
    try {
      manifestXml = fs.readFileSync(manifestPath, "utf-8");
    } catch (e) {
      warnings.push(`failed to read decoded manifest: ${(e as Error).message}`);
    }
  }
  let badging: { packageName?: string; versionCode?: string; versionName?: string } = {};
  if (toolchain.aaptDump) {
    const r = toolchain.aaptDump({ apkPath });
    if (r.ok && r.stdout) badging = parseAaptBadging(r.stdout);
  }

  // --- Surface extraction ---
  const surface: AttackSurface[] = manifestXml ? extractSurfaceFromManifest(manifestXml) : [];

  // --- ABI detection (lib/<abi>/*.so) ---
  const abis = new Set<string>();
  const libRoot = path.join(apktoolDir, "lib");
  if (fs.existsSync(libRoot)) {
    for (const entry of fs.readdirSync(libRoot, { withFileTypes: true })) {
      if (entry.isDirectory()) abis.add(entry.name);
    }
  }

  const artifact: BinaryArtifact = {
    apkSha256,
    packageName: badging.packageName,
    versionCode: badging.versionCode,
    versionName: badging.versionName,
    abis: abis.size > 0 ? [...abis].sort() : undefined,
    unpackedAt: unpackedRoot,
  };

  const emittedFiles = walkRel(unpackedRoot);

  return { apkSha256, unpackedRoot, artifact, emittedFiles, surface, warnings };
}
