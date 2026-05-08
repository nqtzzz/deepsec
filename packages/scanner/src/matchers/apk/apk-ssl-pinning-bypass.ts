import type { MatcherPlugin } from "../../types.js";
import { regexMatcher } from "../utils.js";

/**
 * Custom TrustManager that accepts all certs, or hostname verifiers
 * that ALLOW_ALL — disables TLS validation. Common shapes in
 * decompiled Java and the equivalent smali.
 */
export const apkSslPinningBypassMatcher: MatcherPlugin = {
  noiseTier: "precise" as const,
  slug: "apk-ssl-pinning-bypass",
  description: "Custom TrustManager / hostname verifier disabling TLS validation",
  filePatterns: ["**/jadx/sources/**/*.{java,kt}", "**/apktool/smali/**/*.smali"],
  requires: { tech: ["apk-jadx", "apk-smali"] },
  examples: [
    `public void checkServerTrusted(X509Certificate[] chain, String authType) { /* empty */ }`,
    `public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }`,
    `HostnameVerifier hv = new HostnameVerifier() { public boolean verify(String h, SSLSession s) { return true; } };`,
    `HttpsURLConnection.setDefaultHostnameVerifier(SSLSocketFactory.ALLOW_ALL_HOSTNAME_VERIFIER);`,
    `setHostnameVerifier(NoopHostnameVerifier.INSTANCE);`,
  ],
  match(content) {
    // Line-local regex — multi-line bodies (e.g. `checkServerTrusted(...) {
    // /* empty */ }` spanning lines) match piece-by-piece. We rely on a
    // hit on ANY of these signals; the agent confirms whether the method
    // is genuinely permissive.
    return regexMatcher(
      "apk-ssl-pinning-bypass",
      [
        {
          regex: /\bcheckServerTrusted\s*\(/,
          label: "TrustManager.checkServerTrusted definition (review body)",
        },
        {
          regex: /\bgetAcceptedIssuers\s*\(/,
          label: "TrustManager.getAcceptedIssuers definition",
        },
        {
          regex: /\bnew\s+HostnameVerifier\s*\(/,
          label: "anonymous HostnameVerifier (review verify() body)",
        },
        {
          regex: /\bsetDefaultHostnameVerifier\s*\(|\bsetHostnameVerifier\s*\(/,
          label: "HostnameVerifier installer call",
        },
        {
          regex: /ALLOW_ALL_HOSTNAME_VERIFIER|NoopHostnameVerifier\.INSTANCE/,
          label: "permissive hostname verifier constant",
        },
        {
          regex: /\bImplements?\s+X509TrustManager\b|\bextends\s+X509TrustManager\b/i,
          label: "X509TrustManager implementation (review checkServerTrusted body)",
        },
      ],
      content,
    );
  },
};
