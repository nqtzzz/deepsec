import type { MatcherPlugin } from "../../types.js";
import { regexMatcher } from "../utils.js";

/**
 * Cleartext (HTTP) traffic permitted — manifest opt-in or absent
 * network-security-config. Flags both the manifest attribute and the
 * NSC `<base-config cleartextTrafficPermitted="true"/>` shape.
 */
export const apkCleartextTrafficMatcher: MatcherPlugin = {
  noiseTier: "precise" as const,
  slug: "apk-cleartext-traffic",
  description: "Cleartext HTTP traffic enabled via manifest or network-security-config",
  filePatterns: [
    "**/apktool/AndroidManifest.xml",
    "**/apktool/res/xml/network_security_config.xml",
    "**/apktool/res/xml/*network*.xml",
  ],
  requires: { tech: ["apk-unpacked"] },
  examples: [
    `<application android:usesCleartextTraffic="true">`,
    `<base-config cleartextTrafficPermitted="true"/>`,
    `<domain-config cleartextTrafficPermitted="true"><domain>api.example.com</domain></domain-config>`,
  ],
  match(content) {
    return regexMatcher(
      "apk-cleartext-traffic",
      [
        {
          regex: /\bandroid:usesCleartextTraffic="true"/,
          label: "manifest: usesCleartextTraffic=true",
        },
        {
          regex: /\bcleartextTrafficPermitted="true"/,
          label: "network-security-config: cleartext permitted",
        },
      ],
      content,
    );
  },
};
