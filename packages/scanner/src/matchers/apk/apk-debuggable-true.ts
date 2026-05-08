import type { MatcherPlugin } from "../../types.js";
import { regexMatcher } from "../utils.js";

/**
 * `android:debuggable="true"` on the application — anyone can attach
 * jdb / Frida without root. Should always be false in release builds.
 */
export const apkDebuggableTrueMatcher: MatcherPlugin = {
  noiseTier: "precise" as const,
  slug: "apk-debuggable-true",
  description: "android:debuggable=true on application — release builds must be false",
  filePatterns: ["**/apktool/AndroidManifest.xml"],
  requires: { tech: ["apk-unpacked"] },
  examples: [
    `<application android:debuggable="true">`,
    `<application android:label="x" android:debuggable="true" android:theme="@style/T">`,
  ],
  match(content) {
    return regexMatcher(
      "apk-debuggable-true",
      [
        {
          regex: /\bandroid:debuggable="true"/,
          label: "android:debuggable=true (release builds must be false)",
        },
      ],
      content,
    );
  },
};
