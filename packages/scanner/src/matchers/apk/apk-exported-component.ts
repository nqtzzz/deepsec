import type { MatcherPlugin } from "../../types.js";
import { regexMatcher } from "../utils.js";

/**
 * Exported Activity / Service / Receiver / Provider on an unpacked APK.
 * Distinct from `android-manifest-export` — that runs on source-tree
 * manifests; this targets the apktool-decoded manifest under the
 * unpacked tree, gated on `apk-unpacked` tech tag.
 */
export const apkExportedComponentMatcher: MatcherPlugin = {
  noiseTier: "noisy" as const,
  slug: "apk-exported-component",
  description: "Exported components on an unpacked APK — IPC reach without app boundary",
  filePatterns: ["**/apktool/AndroidManifest.xml"],
  requires: { tech: ["apk-unpacked"] },
  examples: [
    `<activity android:name=".A" android:exported="true"/>`,
    `<service android:name=".S" android:exported="true"/>`,
    `<receiver android:name=".R" android:exported="true"/>`,
    `<provider android:name=".P" android:exported="true" android:authorities="com.x"/>`,
    `<activity android:name=".Legacy"><intent-filter><action android:name="x"/></intent-filter></activity>`,
  ],
  match(content) {
    return regexMatcher(
      "apk-exported-component",
      [
        {
          regex: /<(?:activity|service|receiver|provider)\b[^>]*android:exported="true"/,
          label: "exported component (explicit)",
        },
        {
          regex: /<(?:activity|service|receiver|provider)\b[^>]*>\s*[\s\S]*?<intent-filter\b/,
          label: "intent-filter on component (implicit pre-API-31 export)",
        },
        {
          regex: /<provider\b[^>]*android:authorities="[^"]+"/,
          label: "ContentProvider authorities — confirm permission scope",
        },
      ],
      content,
    );
  },
};
