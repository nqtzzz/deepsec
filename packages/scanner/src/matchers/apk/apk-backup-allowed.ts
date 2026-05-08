import type { MatcherPlugin } from "../../types.js";
import { regexMatcher } from "../utils.js";

/**
 * `android:allowBackup="true"` without `android:fullBackupContent`
 * exfiltrates app private data via `adb backup`. Default is true on
 * pre-API-23 — flag the explicit form too so reviewers consider rules.
 */
export const apkBackupAllowedMatcher: MatcherPlugin = {
  noiseTier: "noisy" as const,
  slug: "apk-backup-allowed",
  description: "Backups allowed without scoping rules — adb backup can exfiltrate private data",
  filePatterns: ["**/apktool/AndroidManifest.xml"],
  requires: { tech: ["apk-unpacked"] },
  examples: [
    `<application android:allowBackup="true">`,
    `<application android:allowBackup="true" android:label="x">`,
  ],
  match(content) {
    // We can't easily express "allowBackup=true AND no fullBackupContent
    // anywhere on the application element" in a line-local regex (the
    // matcher walks line-by-line). So we flag every allowBackup=true
    // and let the agent confirm whether FullBackupContent rules exist.
    // Tradeoff: a few extra candidates on safely-configured apps; the
    // agent will dismiss them on review.
    if (/android:fullBackupContent="[^"]*"/.test(content)) {
      // FullBackupContent rule somewhere on the application element →
      // surface scoped, suppress this matcher.
      return [];
    }
    return regexMatcher(
      "apk-backup-allowed",
      [
        {
          regex: /\bandroid:allowBackup="true"/,
          label: "allowBackup=true (no fullBackupContent rules in manifest)",
        },
      ],
      content,
    );
  },
};
