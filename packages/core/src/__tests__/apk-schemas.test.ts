import { describe, expect, it } from "vitest";
import {
  attackSurfaceSchema,
  binaryArtifactSchema,
  debugEventSchema,
  evidenceSchema,
  fileRecordSchema,
  findingSchema,
  hypothesisSchema,
  kbEntrySchema,
  runtimeEnvSchema,
} from "../schemas.js";

describe("APK / hypothesis schemas", () => {
  describe("hypothesisSchema", () => {
    it("accepts a complete pending hypothesis", () => {
      const valid = {
        id: "h1",
        claim: "WebView JS bridge reachable from untrusted origin",
        attackVector: "deeplink → loadUrl()",
        preconditions: ["exported activity", "JS enabled"],
        payloadSpec: { kind: "deeplink", generator: "templated" },
        status: "pending",
        confidence: "high",
      };
      expect(() => hypothesisSchema.parse(valid)).not.toThrow();
    });

    it("rejects unknown payload kind", () => {
      const invalid = {
        id: "h1",
        claim: "x",
        attackVector: "y",
        preconditions: [],
        payloadSpec: { kind: "telepathy" },
        status: "pending",
        confidence: "low",
      };
      expect(() => hypothesisSchema.parse(invalid)).toThrow();
    });

    it("rejects unknown status", () => {
      const invalid = {
        id: "h1",
        claim: "x",
        attackVector: "y",
        preconditions: [],
        status: "definitely",
        confidence: "low",
      };
      expect(() => hypothesisSchema.parse(invalid)).toThrow();
    });
  });

  describe("debugEventSchema", () => {
    it("accepts a syscall event", () => {
      const ev = { ts: 1000, kind: "syscall", pid: 1234, payload: { name: "openat" } };
      expect(() => debugEventSchema.parse(ev)).not.toThrow();
    });

    it("accepts a frida hook event with stack", () => {
      const ev = {
        ts: 2000,
        kind: "frida_hook",
        stack: [{ symbol: "WebView.loadUrl", file: "WebView.java", line: 42 }],
      };
      expect(() => debugEventSchema.parse(ev)).not.toThrow();
    });

    it("rejects unknown kind", () => {
      expect(() => debugEventSchema.parse({ ts: 1, kind: "telepathy" })).toThrow();
    });
  });

  describe("kbEntrySchema", () => {
    it("accepts a poc entry with refs", () => {
      const valid = {
        id: "cve-2024-1",
        kind: "poc",
        title: "WebView RCE",
        body: "...",
        vulnSlugs: ["apk-webview-jsinterface"],
        techTags: ["apk-jadx", "android"],
        references: [{ cve: "CVE-2024-1234" }],
        source: "human",
        createdAt: "2026-04-01T00:00:00Z",
      };
      expect(() => kbEntrySchema.parse(valid)).not.toThrow();
    });

    it("rejects entry with unknown kind", () => {
      const invalid = {
        id: "x",
        kind: "lore",
        title: "x",
        body: "x",
        vulnSlugs: [],
        techTags: [],
        source: "human",
        createdAt: "x",
      };
      expect(() => kbEntrySchema.parse(invalid)).toThrow();
    });
  });

  describe("runtimeEnvSchema", () => {
    it("accepts an emulator env", () => {
      const env = {
        id: "emu-1",
        kind: "emulator",
        arch: "arm64",
        baseImage: "android-13-google-apis",
        toolchain: ["frida", "adb"],
        network: "egress-allowlist",
        seccomp: "default",
        ttlSec: 600,
        createdAt: "2026-01-01T00:00:00Z",
      };
      expect(() => runtimeEnvSchema.parse(env)).not.toThrow();
    });
  });

  describe("evidenceSchema + binaryArtifactSchema + attackSurfaceSchema", () => {
    it("evidence accepts partial fields", () => {
      expect(() => evidenceSchema.parse({})).not.toThrow();
      expect(() =>
        evidenceSchema.parse({ debugEvents: ["run1"], pocArtifact: "sha256:abc" }),
      ).not.toThrow();
    });

    it("binaryArtifact requires sha256", () => {
      expect(() => binaryArtifactSchema.parse({})).toThrow();
      expect(() => binaryArtifactSchema.parse({ apkSha256: "deadbeef" })).not.toThrow();
    });

    it("attackSurface accepts deeplink with details", () => {
      expect(() =>
        attackSurfaceSchema.parse({
          kind: "deeplink",
          name: "myapp://open",
          exported: true,
          details: { scheme: "myapp", host: "open" },
        }),
      ).not.toThrow();
    });
  });
});

describe("findingSchema with APK extensions", () => {
  it("accepts a finding with hypotheses + reconRefs + evidence", () => {
    const valid = {
      severity: "HIGH",
      vulnSlug: "apk-webview-jsinterface",
      title: "JS interface RCE",
      description: "...",
      lineNumbers: [42],
      recommendation: "remove addJavascriptInterface",
      confidence: "high",
      reconRefs: ["webview-rce", "deeplink-host-confusion"],
      hypotheses: [
        {
          id: "h1",
          claim: "x",
          attackVector: "y",
          preconditions: [],
          status: "confirmed",
          confidence: "high",
        },
      ],
      evidence: { pocArtifact: "sha256:cafe" },
    };
    expect(() => findingSchema.parse(valid)).not.toThrow();
  });

  it("still accepts a legacy finding without APK fields", () => {
    const legacy = {
      severity: "HIGH",
      vulnSlug: "xss",
      title: "XSS",
      description: "...",
      lineNumbers: [10],
      recommendation: "escape",
      confidence: "high",
    };
    expect(() => findingSchema.parse(legacy)).not.toThrow();
  });
});

describe("fileRecordSchema with APK extensions", () => {
  it("accepts a record with binaryArtifact + surface", () => {
    const valid = {
      filePath: "unpacked/abc/AndroidManifest.xml",
      projectId: "test",
      candidates: [],
      lastScannedAt: "2026-04-01T14:30:52.000Z",
      lastScannedRunId: "run1",
      fileHash: "abc",
      findings: [],
      analysisHistory: [],
      status: "pending",
      binaryArtifact: { apkSha256: "deadbeef", packageName: "com.example.app" },
      surface: [
        { kind: "activity", name: ".MainActivity", exported: true },
        {
          kind: "deeplink",
          name: "myapp://open",
          exported: true,
          details: { scheme: "myapp" },
        },
      ],
    };
    expect(() => fileRecordSchema.parse(valid)).not.toThrow();
  });
});
