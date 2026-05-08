/**
 * `deepsec apk` subcommand group.
 *
 *   apk unpack <apk-path> --project-id <id>
 *   apk surface <project-id>
 *   apk kb list|show|promote
 *
 * Wired by `cli.ts:registerApkCommands`. The `unpack` command runs the
 * APK pipeline (apktool + jadx + manifest extraction) and emits a
 * status summary.
 */

import fs from "node:fs";
import type { KBEntryKind } from "@deepsec/core";
import { kbList, kbPromote } from "@deepsec/processor";
import { unpackApk } from "@deepsec/scanner";
import type { Command } from "commander";
import { BOLD, DIM, GREEN, RESET, YELLOW } from "../formatters.js";
import { resolveProjectId } from "../resolve-project-id.js";

interface UnpackOpts {
  projectId?: string;
  noJadx?: boolean;
  noCache?: boolean;
}

async function unpackHandler(apkPath: string, opts: UnpackOpts): Promise<void> {
  const projectId = resolveProjectId(opts.projectId);
  if (!fs.existsSync(apkPath)) {
    throw new Error(`APK not found: ${apkPath}`);
  }

  console.log(`${BOLD}Unpacking${RESET} ${apkPath} for project ${BOLD}${projectId}${RESET}`);
  const t0 = Date.now();
  const result = unpackApk({
    apkPath,
    projectId,
    withJadx: !opts.noJadx,
    cache: !opts.noCache,
  });
  const ms = Date.now() - t0;

  console.log(`${GREEN}✓${RESET} sha256: ${DIM}${result.apkSha256}${RESET}`);
  console.log(`  unpacked → ${result.unpackedRoot}`);
  if (result.artifact.packageName) {
    console.log(
      `  package: ${BOLD}${result.artifact.packageName}${RESET} v${result.artifact.versionName ?? "?"} (code ${result.artifact.versionCode ?? "?"})`,
    );
  }
  if (result.artifact.abis?.length) {
    console.log(`  ABIs: ${result.artifact.abis.join(", ")}`);
  }
  console.log(
    `  emitted: ${result.emittedFiles.length} files; surface: ${result.surface.length} entries`,
  );
  for (const w of result.warnings) {
    console.log(`  ${YELLOW}warn${RESET}: ${w}`);
  }
  console.log(`  duration: ${ms}ms`);
  console.log("");
  console.log(
    `Next: ${BOLD}deepsec scan --project-id ${projectId} --root ${result.unpackedRoot}${RESET}`,
  );
}

const KB_KINDS: readonly KBEntryKind[] = ["attack", "vector", "surface", "validation", "poc"];

function assertKbKind(s: string): KBEntryKind {
  if (!(KB_KINDS as readonly string[]).includes(s)) {
    throw new Error(`Unknown KB kind: ${s}. Expected one of: ${KB_KINDS.join(", ")}`);
  }
  return s as KBEntryKind;
}

async function kbListHandler(kindArg: string): Promise<void> {
  const kind = assertKbKind(kindArg);
  const entries = kbList(kind);
  if (entries.length === 0) {
    console.log(`${DIM}(no ${kind} entries)${RESET}`);
    return;
  }
  for (const e of entries) {
    const flag = e.reviewedBy ? `${GREEN}✓${RESET}` : `${YELLOW}…${RESET}`;
    console.log(`${flag} ${e.id} — ${e.title}`);
    if (e.vulnSlugs.length || e.techTags.length) {
      console.log(
        `   ${DIM}slugs: ${e.vulnSlugs.join(",")} | tags: ${e.techTags.join(",")}${RESET}`,
      );
    }
  }
}

async function kbPromoteHandler(
  kindArg: string,
  id: string,
  opts: { reviewer: string },
): Promise<void> {
  const kind = assertKbKind(kindArg);
  const promoted = kbPromote(kind, id, opts.reviewer);
  console.log(`${GREEN}✓${RESET} promoted ${kind}/${id} (reviewedBy: ${promoted.reviewedBy})`);
}

/** Register the `deepsec apk` command group on the root program. */
export function registerApkCommands(program: Command): void {
  const apk = program
    .command("apk")
    .description("Android APK pipeline: unpack, attack-surface, KB tools");

  apk
    .command("unpack <apk-path>")
    .description("Unpack an APK and write a virtual source tree under data/<id>/unpacked/")
    .option("--project-id <id>", "Project id (defaults to single project in config)")
    .option("--no-jadx", "Skip jadx decompilation (apktool-only)")
    .option("--no-cache", "Re-run even if the unpacked dir already exists")
    .action(async (apkPath: string, opts: UnpackOpts) => {
      await unpackHandler(apkPath, opts);
    });

  const kb = apk.command("kb").description("Knowledge Base curation");

  kb.command("list <kind>")
    .description(`List KB entries of a kind (${KB_KINDS.join("|")})`)
    .action(async (kind: string) => {
      await kbListHandler(kind);
    });

  kb.command("promote <kind> <id>")
    .description("Promote a proposed KB entry to canonical")
    .requiredOption("--reviewer <name>", "Reviewer identifier (email/username)")
    .action(async (kind: string, id: string, opts: { reviewer: string }) => {
      await kbPromoteHandler(kind, id, opts);
    });
}
