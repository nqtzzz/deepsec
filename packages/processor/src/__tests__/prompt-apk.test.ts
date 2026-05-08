import { describe, expect, it } from "vitest";
import { assemblePrompt } from "../prompt/assemble.js";
import { highlightForTag } from "../prompt/highlights.js";
import { noteForSlug } from "../prompt/slug-notes.js";

describe("APK highlights coverage", () => {
  it("each apk-* tag has a TechHighlight entry", () => {
    for (const tag of ["apk-unpacked", "apk-smali", "apk-jadx", "apk-native", "apk-webview"]) {
      const h = highlightForTag(tag);
      expect(h, `missing highlight for ${tag}`).toBeDefined();
      expect(h?.bullets.length).toBeGreaterThanOrEqual(3);
    }
  });

  it("highlights stay within the bullet length convention (3–6 lines)", () => {
    for (const tag of ["apk-unpacked", "apk-smali", "apk-jadx", "apk-native", "apk-webview"]) {
      const h = highlightForTag(tag);
      expect(h?.bullets.length).toBeLessThanOrEqual(6);
    }
  });
});

describe("APK slug notes coverage", () => {
  it("each new APK matcher slug has a slug note", () => {
    const slugs = [
      "apk-exported-component",
      "apk-deeplink-handler",
      "apk-webview-jsinterface",
      "apk-cleartext-traffic",
      "apk-debuggable-true",
      "apk-backup-allowed",
      "apk-hardcoded-secret",
      "apk-insecure-broadcast",
      "apk-unsafe-pendingintent",
      "apk-content-provider-sql",
      "apk-ssl-pinning-bypass",
      "apk-native-dangerous-import",
      "apk-jni-bridge",
    ];
    for (const slug of slugs) {
      expect(noteForSlug(slug), `missing slug note for ${slug}`).toBeDefined();
    }
  });
});

describe("assemblePrompt — APK recon gate", () => {
  it("source-only batch does NOT include the recon-gate paragraph", () => {
    const result = assemblePrompt({
      detectedTags: ["nextjs"],
      batchSlugs: ["xss"],
      batchLanguages: ["typescript"],
    });
    expect(result.meta.apkReconGateApplied).toBe(false);
    expect(result.prompt).not.toMatch(/Forced Recon Workflow/);
  });

  it("APK batch includes the recon-gate paragraph", () => {
    const result = assemblePrompt({
      detectedTags: ["apk-unpacked", "apk-jadx"],
      batchSlugs: ["apk-webview-jsinterface"],
    });
    expect(result.meta.apkReconGateApplied).toBe(true);
    expect(result.prompt).toMatch(/Forced Recon Workflow/);
    expect(result.prompt).toMatch(/RECON\./);
    expect(result.prompt).toMatch(/HYPOTHESIZE\./);
    expect(result.prompt).toMatch(/reconRefs/);
    expect(result.prompt).toMatch(/hypotheses/);
  });

  it("APK batch with reconBlock includes both the block and the gate", () => {
    const reconBlock =
      "## Recon (Knowledge Base)\n\n### Known Attacks\n- `webview-rce` — **WebView RCE**";
    const result = assemblePrompt({
      detectedTags: ["apk-unpacked"],
      batchSlugs: ["apk-webview-jsinterface"],
      reconBlock,
    });
    expect(result.prompt).toMatch(/Recon \(Knowledge Base\)/);
    expect(result.prompt).toMatch(/webview-rce/);
    expect(result.prompt).toMatch(/Forced Recon Workflow/);
    // recon block should appear BEFORE the gate paragraph
    expect(result.prompt.indexOf("Recon (Knowledge Base)")).toBeLessThan(
      result.prompt.indexOf("Forced Recon Workflow"),
    );
    expect(result.meta.reconBlockChars).toBeGreaterThan(0);
  });

  it("APK batch without reconBlock still emits the gate", () => {
    const result = assemblePrompt({
      detectedTags: ["apk-smali"],
      batchSlugs: [],
    });
    expect(result.prompt).toMatch(/Forced Recon Workflow/);
    expect(result.meta.reconBlockChars).toBe(0);
  });
});
