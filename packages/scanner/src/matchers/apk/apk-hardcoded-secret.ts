import type { MatcherPlugin } from "../../types.js";
import { regexMatcher } from "../utils.js";

/**
 * Hardcoded credentials in APK content: strings.xml resources, smali
 * `const-string` constants, JADX-decompiled `String foo = "..."`. The
 * existing `secrets-exposure` matcher targets source patterns that
 * don't all survive obfuscation; this matcher targets the binary-derived
 * shapes specifically.
 */
export const apkHardcodedSecretMatcher: MatcherPlugin = {
  noiseTier: "noisy" as const,
  slug: "apk-hardcoded-secret",
  description:
    "API keys / tokens / credentials in APK strings.xml, smali const-string, or decompiled Java",
  filePatterns: [
    "**/apktool/res/values/strings.xml",
    "**/apktool/res/values/*.xml",
    "**/apktool/smali/**/*.smali",
    "**/jadx/sources/**/*.{java,kt}",
  ],
  requires: { tech: ["apk-unpacked"] },
  examples: [
    `<string name="api_key">AIzaSyA-abc123def456ghi789jkl012mno345pqrs</string>`,
    `const-string v0, "AKIAIOSFODNN7EXAMPLE"`,
    `String token = "ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ012345abcd";`,
    `private static final String SLACK = "xoxb-1234567890-abcdefghijkl";`,
    `const-string v0, "sk_live_EXAMPLENOTAREALKEYXX"`,
    `<string name="test_url">https://adm1n:passw0rd@dev.victim.com</string>`,
  ],
  match(content) {
    return regexMatcher(
      "apk-hardcoded-secret",
      [
        // AWS access key id (smali / Java / strings.xml)
        { regex: /AKIA[0-9A-Z]{16}/, label: "AWS access key id" },
        // GitHub personal access token
        { regex: /ghp_[A-Za-z0-9]{36,}/, label: "GitHub PAT (ghp_*)" },
        // Stripe live secret key
        { regex: /sk_live_[A-Za-z0-9]{20,}/, label: "Stripe live secret key" },
        // Google API key (39 chars after AIzaSy)
        { regex: /AIzaSy[A-Za-z0-9_-]{33}/, label: "Google API key" },
        // Slack tokens
        { regex: /xox[baprs]-[A-Za-z0-9-]{10,}/, label: "Slack token" },
        // const-string constants holding suspicious-shaped values (hex / base64-ish blobs)
        {
          regex: /const-string\s+v\d+,\s*"[A-Za-z0-9+/=_-]{32,}"/,
          label: "smali: long const-string (review for credential)",
        },
        // strings.xml secret-shaped resources
        {
          regex:
            /<string\s+name="[^"]*(?:secret|token|api[_-]?key|password|client[_-]?secret)[^"]*"/i,
          label: "strings.xml: secret-named resource",
        },
        // Basic-auth-style credentials embedded in a URL — catches the
        // OVAA-style `https://user:pass@host` shape regardless of the
        // surrounding resource name.
        {
          regex: /https?:\/\/[A-Za-z0-9._%+-]+:[^@\s"<>]+@[A-Za-z0-9.-]+/,
          label: "URL with embedded credentials (user:pass@host)",
        },
      ],
      content,
    );
  },
};
