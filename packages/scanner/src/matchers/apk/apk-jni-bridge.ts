import type { MatcherPlugin } from "../../types.js";
import { regexMatcher } from "../utils.js";

/**
 * JNI bridges — Java `native` methods + `System.loadLibrary` calls. The
 * Java side becomes attacker-controllable when reachable from an
 * exported component; the native side runs without Java's memory safety.
 */
export const apkJniBridgeMatcher: MatcherPlugin = {
  noiseTier: "noisy" as const,
  slug: "apk-jni-bridge",
  description:
    "Java native method declarations + System.loadLibrary — cross-language taint surface",
  filePatterns: ["**/jadx/sources/**/*.{java,kt}", "**/apktool/smali/**/*.smali"],
  requires: { tech: ["apk-jadx", "apk-smali"] },
  examples: [
    `public native String nativeDecrypt(String input);`,
    `public static native int compute(byte[] data);`,
    `static { System.loadLibrary("crypto"); }`,
    `System.loadLibrary("native-lib");`,
    `.method public native nativeFoo(Ljava/lang/String;)Ljava/lang/String;`,
  ],
  match(content) {
    return regexMatcher(
      "apk-jni-bridge",
      [
        {
          regex:
            /\b(?:public|private|protected|static)?\s*(?:static\s+)?native\s+\w[\w<>[\]]*\s+\w+\s*\(/,
          label: "Java/Kotlin native method declaration",
        },
        {
          regex: /System\.loadLibrary\s*\(\s*["']([^"']+)["']\s*\)/,
          label: "System.loadLibrary call",
        },
        {
          regex: /\.method\b[^\n]*\bnative\b/,
          label: "smali: native method",
        },
      ],
      content,
    );
  },
};
