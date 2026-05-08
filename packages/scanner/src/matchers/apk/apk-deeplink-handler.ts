import type { MatcherPlugin } from "../../types.js";
import { regexMatcher } from "../utils.js";

/**
 * Deeplink intent-filters on an unpacked APK manifest. The pattern is
 * always reachable to anyone holding the URI scheme; the bug is in the
 * handler. We flag the surface here and rely on the agent to chase the
 * handler in smali/jadx output.
 */
export const apkDeeplinkHandlerMatcher: MatcherPlugin = {
  noiseTier: "normal" as const,
  slug: "apk-deeplink-handler",
  description:
    "Deeplink schemes / intent-filter <data> entries — public URL surface; review host/path validation in handler",
  filePatterns: ["**/apktool/AndroidManifest.xml"],
  requires: { tech: ["apk-unpacked"] },
  examples: [
    `<data android:scheme="myapp"/>`,
    `<data android:scheme="https" android:host="example.com"/>`,
    `<data android:scheme="myapp" android:host="open" android:pathPrefix="/v1"/>`,
    `<data android:scheme="myapp" android:pathPattern=".*"/>`,
  ],
  match(content) {
    return regexMatcher(
      "apk-deeplink-handler",
      [
        {
          regex: /<data\s+[^/]*android:scheme="[^"]+"/,
          label: "deeplink scheme — chase handler in smali/jadx",
        },
        {
          regex: /<data\s+[^/]*android:host="[^"]+"/,
          label: "deeplink host — confirm host validation in handler",
        },
        {
          regex: /<data\s+[^/]*android:pathPattern="[^"]+"/,
          label: "deeplink pathPattern — wildcards reach any handler path",
        },
      ],
      content,
    );
  },
};
