import { describe, expect, it } from "vitest";
import { apkBackupAllowedMatcher } from "../matchers/apk/apk-backup-allowed.js";
import { apkCleartextTrafficMatcher } from "../matchers/apk/apk-cleartext-traffic.js";
import { apkContentProviderSqlMatcher } from "../matchers/apk/apk-content-provider-sql.js";
import { apkDebuggableTrueMatcher } from "../matchers/apk/apk-debuggable-true.js";
import { apkDeeplinkHandlerMatcher } from "../matchers/apk/apk-deeplink-handler.js";
import { apkExportedComponentMatcher } from "../matchers/apk/apk-exported-component.js";
import { apkHardcodedSecretMatcher } from "../matchers/apk/apk-hardcoded-secret.js";
import { apkInsecureBroadcastMatcher } from "../matchers/apk/apk-insecure-broadcast.js";
import { apkJniBridgeMatcher } from "../matchers/apk/apk-jni-bridge.js";
import { apkNativeDangerousImportMatcher } from "../matchers/apk/apk-native-dangerous-import.js";
import { apkSslPinningBypassMatcher } from "../matchers/apk/apk-ssl-pinning-bypass.js";
import { apkUnsafePendingintentMatcher } from "../matchers/apk/apk-unsafe-pendingintent.js";
import { apkWebviewJsinterfaceMatcher } from "../matchers/apk/apk-webview-jsinterface.js";
import { createDefaultRegistry } from "../matchers/index.js";

describe("apk matchers — registry wiring", () => {
  it("are all registered in the default registry", () => {
    const slugs = new Set(
      createDefaultRegistry()
        .getAll()
        .map((m) => m.slug),
    );
    for (const slug of [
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
    ]) {
      expect(slugs.has(slug)).toBe(true);
    }
  });

  it("each declares an apk-* tech gate (so they stay dormant on source-only repos)", () => {
    const apkMatchers = [
      apkExportedComponentMatcher,
      apkDeeplinkHandlerMatcher,
      apkWebviewJsinterfaceMatcher,
      apkCleartextTrafficMatcher,
      apkDebuggableTrueMatcher,
      apkBackupAllowedMatcher,
      apkHardcodedSecretMatcher,
      apkInsecureBroadcastMatcher,
      apkUnsafePendingintentMatcher,
      apkContentProviderSqlMatcher,
      apkSslPinningBypassMatcher,
      apkNativeDangerousImportMatcher,
      apkJniBridgeMatcher,
    ];
    for (const m of apkMatchers) {
      const tech = m.requires?.tech ?? [];
      expect(tech.some((t) => t.startsWith("apk-"))).toBe(true);
    }
  });
});

describe("apk matcher behavior — manifest pipeline", () => {
  const manifest = `<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
  <application
      android:debuggable="true"
      android:allowBackup="true"
      android:usesCleartextTraffic="true">
    <activity android:name=".MainActivity" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.VIEW"/>
        <data android:scheme="myapp" android:host="open"/>
      </intent-filter>
    </activity>
    <provider
        android:name=".LeakyProvider"
        android:authorities="com.example.leak"
        android:exported="true"/>
  </application>
</manifest>`;

  const filePath = "data/proj/unpacked/abc/apktool/AndroidManifest.xml";

  it("apk-exported-component fires on activity + provider", () => {
    const candidates = apkExportedComponentMatcher.match(manifest, filePath);
    expect(candidates.length).toBeGreaterThan(0);
    expect(candidates.map((c) => c.matchedPattern).join(" ")).toMatch(/exported|ContentProvider/);
  });

  it("apk-deeplink-handler fires on scheme + host", () => {
    const candidates = apkDeeplinkHandlerMatcher.match(manifest, filePath);
    expect(candidates.length).toBeGreaterThanOrEqual(2);
  });

  it("apk-debuggable-true fires once", () => {
    const candidates = apkDebuggableTrueMatcher.match(manifest, filePath);
    expect(candidates).toHaveLength(1);
  });

  it("apk-backup-allowed fires (no fullBackupContent rules present)", () => {
    const candidates = apkBackupAllowedMatcher.match(manifest, filePath);
    expect(candidates.length).toBeGreaterThan(0);
  });

  it("apk-cleartext-traffic fires on usesCleartextTraffic", () => {
    const candidates = apkCleartextTrafficMatcher.match(manifest, filePath);
    expect(candidates.length).toBeGreaterThan(0);
  });

  it("apk-backup-allowed does NOT fire when fullBackupContent rules are present", () => {
    const safeManifest = `<application android:allowBackup="true" android:fullBackupContent="@xml/rules"/>`;
    expect(apkBackupAllowedMatcher.match(safeManifest, filePath)).toEqual([]);
  });
});

describe("apk matcher behavior — Java/JADX pipeline", () => {
  const filePath = "data/proj/unpacked/abc/jadx/sources/com/example/Web.java";

  it("apk-webview-jsinterface fires on @JavascriptInterface + addJavascriptInterface", () => {
    const java = `
import android.webkit.WebView;
class Web {
  void f(WebView w) {
    w.getSettings().setJavaScriptEnabled(true);
    w.addJavascriptInterface(new Bridge(), "Android");
  }
  static class Bridge {
    @JavascriptInterface public String token() { return "secret"; }
  }
}`;
    const candidates = apkWebviewJsinterfaceMatcher.match(java, filePath);
    expect(candidates.length).toBeGreaterThan(0);
  });

  it("apk-content-provider-sql fires on rawQuery with concat", () => {
    const java = `
class MyProvider extends ContentProvider {
  public Cursor query(Uri u, String[] proj, String selection, String[] args, String order) {
    return db.rawQuery("SELECT * FROM t WHERE " + selection, null);
  }
}`;
    const candidates = apkContentProviderSqlMatcher.match(java, filePath);
    expect(candidates.length).toBeGreaterThanOrEqual(2);
  });

  it("apk-ssl-pinning-bypass fires on a noop hostname verifier", () => {
    const java = `
HostnameVerifier hv = new HostnameVerifier() {
  public boolean verify(String h, SSLSession s) { return true; }
};
HttpsURLConnection.setDefaultHostnameVerifier(hv);`;
    const candidates = apkSslPinningBypassMatcher.match(java, filePath);
    expect(candidates.length).toBeGreaterThan(0);
  });

  it("apk-jni-bridge fires on native methods + System.loadLibrary", () => {
    const java = `
class Crypto {
  static { System.loadLibrary("crypto"); }
  public native String decrypt(String input);
}`;
    const candidates = apkJniBridgeMatcher.match(java, filePath);
    expect(candidates.length).toBeGreaterThanOrEqual(2);
  });

  it("apk-unsafe-pendingintent fires on FLAG_MUTABLE", () => {
    const java = `PendingIntent pi = PendingIntent.getActivity(this, 0, intent, PendingIntent.FLAG_MUTABLE);`;
    const candidates = apkUnsafePendingintentMatcher.match(java, filePath);
    expect(candidates.length).toBeGreaterThan(0);
  });

  it("apk-insecure-broadcast fires on sendBroadcast call", () => {
    const java = `context.sendBroadcast(new Intent("ACTION"));`;
    const candidates = apkInsecureBroadcastMatcher.match(java, filePath);
    expect(candidates.length).toBeGreaterThan(0);
  });

  it("apk-hardcoded-secret fires on a Google API key in a strings.xml entry", () => {
    const xml = `<resources><string name="api_key">AIzaSyA-abc123def456ghi789jkl012mno345pqrs</string></resources>`;
    const candidates = apkHardcodedSecretMatcher.match(
      xml,
      "data/proj/unpacked/abc/apktool/res/values/strings.xml",
    );
    expect(candidates.length).toBeGreaterThan(0);
  });
});

describe("apk matcher behavior — native libs", () => {
  it("apk-native-dangerous-import fires on system + popen + strcpy strings", () => {
    const soContent = "ELF\0...\0system\0...\0popen\0...\0strcpy\0";
    const candidates = apkNativeDangerousImportMatcher.match(
      soContent,
      "data/proj/unpacked/abc/apktool/lib/arm64-v8a/libfake.so",
    );
    expect(candidates.length).toBeGreaterThanOrEqual(3);
  });
});
