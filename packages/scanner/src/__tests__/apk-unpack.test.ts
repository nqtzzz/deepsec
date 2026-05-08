import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  defaultToolchain,
  extractSurfaceFromManifest,
  hashApk,
  isApkFile,
  type Toolchain,
  unpackApk,
} from "../apk/unpack.js";

let tmpRoot: string;

beforeEach(() => {
  tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "deepsec-apk-unpack-"));
});

afterEach(() => {
  fs.rmSync(tmpRoot, { recursive: true, force: true });
});

/** Write a fake APK = ZIP magic + content suffix. Enough to pass isApkFile()
 * and produce a stable sha256. */
function writeFakeApk(rel: string, suffix = "fake apk content"): string {
  const apkPath = path.join(tmpRoot, rel);
  fs.mkdirSync(path.dirname(apkPath), { recursive: true });
  const zipMagic = Buffer.from([0x50, 0x4b, 0x03, 0x04]);
  const body = Buffer.concat([zipMagic, Buffer.from(suffix, "utf-8")]);
  fs.writeFileSync(apkPath, body);
  return apkPath;
}

/** Stub toolchain that writes deterministic content into the output dirs. */
function stubToolchain(opts: {
  manifest?: string;
  smaliFiles?: Record<string, string>;
  jadxFiles?: Record<string, string>;
  nativeLibs?: string[];
  badging?: string;
  apktoolFails?: boolean;
}): Toolchain {
  return {
    apktool: ({ outDir }) => {
      if (opts.apktoolFails) {
        return { ok: false, stderr: "boom" };
      }
      fs.mkdirSync(outDir, { recursive: true });
      if (opts.manifest) {
        fs.writeFileSync(path.join(outDir, "AndroidManifest.xml"), opts.manifest);
      }
      const smaliRoot = path.join(outDir, "smali");
      for (const [rel, content] of Object.entries(opts.smaliFiles ?? {})) {
        const full = path.join(smaliRoot, rel);
        fs.mkdirSync(path.dirname(full), { recursive: true });
        fs.writeFileSync(full, content);
      }
      for (const abi of opts.nativeLibs ?? []) {
        const libDir = path.join(outDir, "lib", abi);
        fs.mkdirSync(libDir, { recursive: true });
        fs.writeFileSync(path.join(libDir, "libfake.so"), "ELF stub");
      }
      return { ok: true };
    },
    jadx: ({ outDir }) => {
      const sourcesRoot = path.join(outDir, "sources");
      fs.mkdirSync(sourcesRoot, { recursive: true });
      for (const [rel, content] of Object.entries(opts.jadxFiles ?? {})) {
        const full = path.join(sourcesRoot, rel);
        fs.mkdirSync(path.dirname(full), { recursive: true });
        fs.writeFileSync(full, content);
      }
      return { ok: true };
    },
    aaptDump: () => ({ ok: true, stdout: opts.badging ?? "" }),
  };
}

describe("isApkFile", () => {
  it("accepts a file with .apk extension and ZIP magic", () => {
    const p = writeFakeApk("good.apk");
    expect(isApkFile(p)).toBe(true);
  });

  it("rejects a non-APK extension even with ZIP magic", () => {
    const p = writeFakeApk("good.zip");
    expect(isApkFile(p)).toBe(false);
  });

  it("rejects a .apk without ZIP magic", () => {
    const p = path.join(tmpRoot, "fake.apk");
    fs.writeFileSync(p, "not a zip");
    expect(isApkFile(p)).toBe(false);
  });

  it("returns false for missing file", () => {
    expect(isApkFile(path.join(tmpRoot, "ghost.apk"))).toBe(false);
  });
});

describe("hashApk", () => {
  it("is deterministic for identical content", () => {
    const a = writeFakeApk("a.apk", "same");
    const b = writeFakeApk("b.apk", "same");
    expect(hashApk(a)).toBe(hashApk(b));
  });

  it("differs for different content", () => {
    const a = writeFakeApk("a.apk", "one");
    const b = writeFakeApk("b.apk", "two");
    expect(hashApk(a)).not.toBe(hashApk(b));
  });
});

describe("extractSurfaceFromManifest", () => {
  it("extracts exported activity + permission", () => {
    const xml = `<manifest>
      <application>
        <activity android:name=".MainActivity" android:exported="true"
                  android:permission="com.example.PERM"/>
      </application>
    </manifest>`;
    const surface = extractSurfaceFromManifest(xml);
    expect(surface).toContainEqual(
      expect.objectContaining({
        kind: "activity",
        name: ".MainActivity",
        exported: true,
        permission: "com.example.PERM",
      }),
    );
  });

  it("treats intent-filter as implicit export (pre-API-31 shape)", () => {
    const xml = `<manifest>
      <application>
        <activity android:name=".LegacyActivity">
          <intent-filter>
            <action android:name="android.intent.action.VIEW"/>
          </intent-filter>
        </activity>
      </application>
    </manifest>`;
    const surface = extractSurfaceFromManifest(xml);
    const a = surface.find((s) => s.name === ".LegacyActivity");
    expect(a?.exported).toBe(true);
  });

  it("extracts deeplinks as separate entries with scheme/host details", () => {
    const xml = `<manifest>
      <application>
        <activity android:name=".DeeplinkActivity" android:exported="true">
          <intent-filter>
            <action android:name="android.intent.action.VIEW"/>
            <data android:scheme="myapp" android:host="open"/>
          </intent-filter>
        </activity>
      </application>
    </manifest>`;
    const surface = extractSurfaceFromManifest(xml);
    const dl = surface.find((s) => s.kind === "deeplink");
    expect(dl).toBeDefined();
    expect(dl?.name).toBe("myapp://open");
    expect(dl?.details?.scheme).toBe("myapp");
    expect(dl?.details?.host).toBe("open");
  });

  it("extracts services, receivers, providers", () => {
    const xml = `<manifest><application>
      <service android:name=".S" android:exported="true"/>
      <receiver android:name=".R" android:exported="false"/>
      <provider android:name=".P" android:exported="true" android:authorities="com.x"/>
    </application></manifest>`;
    const surface = extractSurfaceFromManifest(xml);
    const kinds = new Set(surface.map((s) => s.kind));
    expect(kinds).toEqual(new Set(["service", "receiver", "provider"]));
  });
});

describe("unpackApk", () => {
  it("creates the expected layout under destDir/<sha>/ and returns artifact", () => {
    const apkPath = writeFakeApk("test.apk", "alpha");
    const tc = stubToolchain({
      manifest: `<manifest>
        <application>
          <activity android:name=".A" android:exported="true"/>
        </application>
      </manifest>`,
      smaliFiles: { "com/example/A.smali": ".class public LA;" },
      jadxFiles: { "com/example/A.java": "class A { void hi() {} }" },
      nativeLibs: ["arm64-v8a", "armeabi-v7a"],
      badging: `package: name='com.example.app' versionCode='17' versionName='1.0.5'\n`,
    });

    const result = unpackApk({
      apkPath,
      projectId: "test-proj",
      destDir: path.join(tmpRoot, "out"),
      toolchain: tc,
    });

    expect(result.apkSha256).toMatch(/^[0-9a-f]{64}$/);
    expect(result.unpackedRoot).toBe(path.join(tmpRoot, "out", result.apkSha256));
    expect(result.emittedFiles).toEqual(
      expect.arrayContaining([
        "apktool/AndroidManifest.xml",
        "apktool/smali/com/example/A.smali",
        "apktool/lib/arm64-v8a/libfake.so",
        "jadx/sources/com/example/A.java",
      ]),
    );
    expect(result.artifact).toEqual({
      apkSha256: result.apkSha256,
      packageName: "com.example.app",
      versionCode: "17",
      versionName: "1.0.5",
      abis: ["arm64-v8a", "armeabi-v7a"],
      unpackedAt: result.unpackedRoot,
    });
    expect(result.surface.find((s) => s.name === ".A")?.exported).toBe(true);
    expect(result.warnings).toEqual([]);
  });

  it("is idempotent: re-running with cache=true is a no-op", () => {
    const apkPath = writeFakeApk("a.apk");
    const tc = stubToolchain({ manifest: "<manifest/>" });

    let calls = 0;
    const counting: Toolchain = {
      apktool: (args) => {
        calls++;
        return tc.apktool(args);
      },
      jadx: tc.jadx,
      aaptDump: tc.aaptDump,
    };

    const dest = path.join(tmpRoot, "out");
    unpackApk({ apkPath, projectId: "p", destDir: dest, toolchain: counting });
    unpackApk({ apkPath, projectId: "p", destDir: dest, toolchain: counting });
    expect(calls).toBe(1); // second run skips because dir is populated
  });

  it("re-runs apktool when cache=false even if dest exists", () => {
    const apkPath = writeFakeApk("a.apk");
    let calls = 0;
    const tc: Toolchain = {
      apktool: ({ outDir }) => {
        calls++;
        fs.mkdirSync(outDir, { recursive: true });
        fs.writeFileSync(path.join(outDir, "marker"), `call ${calls}`);
        return { ok: true };
      },
    };

    const dest = path.join(tmpRoot, "out");
    unpackApk({ apkPath, projectId: "p", destDir: dest, toolchain: tc });
    unpackApk({ apkPath, projectId: "p", destDir: dest, toolchain: tc, cache: false });
    expect(calls).toBe(2);
  });

  it("captures warnings when apktool fails but doesn't throw", () => {
    const apkPath = writeFakeApk("a.apk");
    const tc = stubToolchain({ apktoolFails: true });
    const result = unpackApk({
      apkPath,
      projectId: "p",
      destDir: path.join(tmpRoot, "out"),
      toolchain: tc,
    });
    expect(result.warnings.some((w) => w.includes("apktool failed"))).toBe(true);
    expect(result.surface).toEqual([]);
  });

  it("rejects a non-APK file", () => {
    const fake = path.join(tmpRoot, "not-an-apk.txt");
    fs.writeFileSync(fake, "hello");
    expect(() =>
      unpackApk({ apkPath: fake, projectId: "p", destDir: tmpRoot, toolchain: stubToolchain({}) }),
    ).toThrow(/Not an APK/);
  });

  it("rejects projectId with path separator", () => {
    const apkPath = writeFakeApk("a.apk");
    expect(() =>
      unpackApk({
        apkPath,
        projectId: "../escape",
        destDir: tmpRoot,
        toolchain: stubToolchain({}),
      }),
    ).toThrow(/Invalid projectId/);
  });
});

describe("defaultToolchain (smoke)", () => {
  // Just verify the shape — actual tool invocations aren't exercised
  // in CI because apktool/jadx aren't installed. The stub toolchain
  // covers the unpacker's logic.
  it("exposes apktool / jadx / aaptDump callables", () => {
    const tc = defaultToolchain();
    expect(typeof tc.apktool).toBe("function");
    expect(typeof tc.jadx).toBe("function");
    expect(typeof tc.aaptDump).toBe("function");
  });
});
