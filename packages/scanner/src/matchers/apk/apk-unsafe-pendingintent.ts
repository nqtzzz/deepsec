import type { MatcherPlugin } from "../../types.js";
import { regexMatcher } from "../utils.js";

/**
 * `PendingIntent.FLAG_MUTABLE` (or no immutable flag at all on Android
 * 12+) lets a recipient app mutate the intent and act with the sender's
 * identity. The bug shape is the explicit MUTABLE flag and the absence
 * of FLAG_IMMUTABLE on `PendingIntent.getActivity/getBroadcast/getService`.
 */
export const apkUnsafePendingintentMatcher: MatcherPlugin = {
  noiseTier: "normal" as const,
  slug: "apk-unsafe-pendingintent",
  description: "PendingIntent without FLAG_IMMUTABLE — recipient can mutate intent",
  filePatterns: ["**/jadx/sources/**/*.{java,kt}", "**/apktool/smali/**/*.smali"],
  requires: { tech: ["apk-jadx", "apk-smali"] },
  examples: [
    `PendingIntent.getActivity(this, 0, intent, PendingIntent.FLAG_MUTABLE);`,
    `PendingIntent.getBroadcast(ctx, 0, intent, FLAG_UPDATE_CURRENT);`,
    `PendingIntent pi = PendingIntent.getService(c, 1, i, FLAG_MUTABLE | FLAG_UPDATE_CURRENT);`,
    `invoke-static {v0, v1, v2, v3}, Landroid/app/PendingIntent;->getActivity(Landroid/content/Context;ILandroid/content/Intent;I)Landroid/app/PendingIntent;`,
  ],
  match(content) {
    return regexMatcher(
      "apk-unsafe-pendingintent",
      [
        {
          regex: /\bPendingIntent\.FLAG_MUTABLE\b/,
          label: "explicit FLAG_MUTABLE on PendingIntent",
        },
        {
          regex: /\bFLAG_MUTABLE\b/,
          label: "imported FLAG_MUTABLE constant",
        },
        {
          regex: /PendingIntent\.(?:getActivity|getBroadcast|getService)\s*\([^)]*\)/,
          label: "PendingIntent factory — confirm FLAG_IMMUTABLE is set",
        },
        {
          regex:
            /PendingIntent;->getActivity|PendingIntent;->getBroadcast|PendingIntent;->getService/,
          label: "smali: PendingIntent factory invocation",
        },
      ],
      content,
    );
  },
};
