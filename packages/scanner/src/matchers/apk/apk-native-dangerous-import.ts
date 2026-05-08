import type { MatcherPlugin } from "../../types.js";
import { regexMatcher } from "../utils.js";

/**
 * Native libs (.so) inside APK that import dangerous libc symbols. We
 * can't disassemble in this matcher; instead, we treat the .so as text
 * and grep for symbol references that survived the binary as ASCII
 * strings. False positives are common; this is a heads-up signal that
 * the agent disassembles further via the runtime tool bus.
 */
export const apkNativeDangerousImportMatcher: MatcherPlugin = {
  noiseTier: "noisy" as const,
  slug: "apk-native-dangerous-import",
  description: "Native lib referencing dangerous libc symbols (system, popen, strcpy, etc.)",
  filePatterns: ["**/apktool/lib/**/*.so"],
  requires: { tech: ["apk-native"] },
  examples: [`\0system\0`, `\0popen\0`, `\0strcpy\0`, `\0sprintf\0`, `\0gets\0`],
  match(content) {
    return regexMatcher(
      "apk-native-dangerous-import",
      [
        { regex: /\bsystem\b/, label: "imports system()" },
        { regex: /\bpopen\b/, label: "imports popen()" },
        { regex: /\bstrcpy\b/, label: "imports strcpy() — buffer overflow risk" },
        { regex: /\bstrcat\b/, label: "imports strcat() — buffer overflow risk" },
        { regex: /\bsprintf\b/, label: "imports sprintf() — buffer overflow risk" },
        { regex: /\bgets\b/, label: "imports gets() — always exploitable" },
      ],
      content,
    );
  },
};
