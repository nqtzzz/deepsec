import type { MatcherPlugin } from "../../types.js";
import { regexMatcher } from "../utils.js";

/**
 * Broadcast Receiver / sendBroadcast patterns without permissions:
 *   - sendBroadcast(intent) without scope receivers (broad fan-out)
 *   - registerReceiver(receiver, filter) without RECEIVER_EXPORTED flag
 *   - dynamic registration that any app can hit on Android 13+
 */
export const apkInsecureBroadcastMatcher: MatcherPlugin = {
  noiseTier: "noisy" as const,
  slug: "apk-insecure-broadcast",
  description: "Broadcasts without permission / explicit RECEIVER_EXPORTED flag",
  filePatterns: ["**/jadx/sources/**/*.{java,kt}", "**/apktool/smali/**/*.smali"],
  requires: { tech: ["apk-jadx", "apk-smali"] },
  examples: [
    `context.sendBroadcast(intent);`,
    `getApplicationContext().sendBroadcast(new Intent("ACTION"));`,
    `registerReceiver(receiver, filter);`,
    `registerReceiver(receiver, new IntentFilter("X"));`,
    `invoke-virtual {p0, v1}, Landroid/content/Context;->sendBroadcast(Landroid/content/Intent;)V`,
  ],
  match(content) {
    return regexMatcher(
      "apk-insecure-broadcast",
      [
        {
          regex: /\bsendBroadcast\s*\(\s*[^)]*\)/,
          label: "sendBroadcast (no permission scoping confirmed)",
        },
        {
          regex: /\bregisterReceiver\s*\(\s*[^)]+,\s*[^)]+\)/,
          label: "registerReceiver — confirm RECEIVER_EXPORTED flag",
        },
        {
          regex: /Context;->sendBroadcast\(/,
          label: "smali: sendBroadcast invocation",
        },
        {
          regex: /Context;->registerReceiver\(/,
          label: "smali: registerReceiver invocation",
        },
      ],
      content,
    );
  },
};
