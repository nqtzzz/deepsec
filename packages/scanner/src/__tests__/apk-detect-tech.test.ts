import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { detectTech } from "../detect-tech.js";

let tmpRoot: string;

function write(rel: string, content: string) {
  const full = path.join(tmpRoot, rel);
  fs.mkdirSync(path.dirname(full), { recursive: true });
  fs.writeFileSync(full, content);
}

beforeEach(() => {
  tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "deepsec-apk-detect-"));
});

afterEach(() => {
  fs.rmSync(tmpRoot, { recursive: true, force: true });
});

describe("detectTech: apk-* tags", () => {
  it("emits apk-unpacked + android when apktool/AndroidManifest.xml is present", () => {
    write("apktool/AndroidManifest.xml", "<manifest/>");
    const tags = detectTech(tmpRoot).tags;
    expect(tags).toEqual(expect.arrayContaining(["apk-unpacked", "android"]));
  });

  it("emits apk-smali when apktool/smali tree exists", () => {
    write("apktool/AndroidManifest.xml", "<manifest/>");
    fs.mkdirSync(path.join(tmpRoot, "apktool", "smali"), { recursive: true });
    const tags = detectTech(tmpRoot).tags;
    expect(tags).toEqual(expect.arrayContaining(["apk-smali", "apk-unpacked", "android"]));
  });

  it("emits apk-jadx when jadx/sources tree exists", () => {
    write("jadx/sources/com/example/A.java", "class A {}");
    const tags = detectTech(tmpRoot).tags;
    expect(tags).toContain("apk-jadx");
    expect(tags).toContain("apk-unpacked");
  });

  it("emits apk-native when apktool/lib/<abi>/ exists", () => {
    write("apktool/AndroidManifest.xml", "<manifest/>");
    fs.mkdirSync(path.join(tmpRoot, "apktool", "lib", "arm64-v8a"), { recursive: true });
    const tags = detectTech(tmpRoot).tags;
    expect(tags).toContain("apk-native");
  });

  it("emits apk-webview when JS-bridge patterns appear in jadx sources", () => {
    write(
      "jadx/sources/com/example/Web.java",
      `import android.webkit.WebView;\nclass Web { void f(WebView w){ w.addJavascriptInterface(new Object(),"x"); } }`,
    );
    const tags = detectTech(tmpRoot).tags;
    expect(tags).toContain("apk-webview");
  });

  it("does NOT emit apk-* tags for an ordinary source repo", () => {
    write("package.json", JSON.stringify({ dependencies: { next: "15.0.0" } }));
    const tags = detectTech(tmpRoot).tags;
    expect(tags).not.toContain("apk-unpacked");
    expect(tags).not.toContain("apk-smali");
    expect(tags).not.toContain("apk-jadx");
    expect(tags).not.toContain("apk-native");
    expect(tags).not.toContain("apk-webview");
  });
});
