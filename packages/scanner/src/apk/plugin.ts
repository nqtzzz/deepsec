/**
 * apkPlugin() — DeepsecPlugin entry point for the APK / binary pipeline.
 *
 * Contributes:
 *   - All APK matchers (already registered by createDefaultRegistry, but
 *     re-exposed here for plugin-based loading)
 *   - A `commands` hook surfacing `deepsec apk unpack <apk> --project-id <id>`
 *
 * In-tree wiring: `createDefaultRegistry()` registers the matchers
 * automatically, so user `deepsec.config.ts` files don't need to add
 * this plugin manually. The plugin entry exists as a stable extension
 * point — external plugins (for an iOS .ipa, OCI image, or firmware
 * pipeline) can follow the same shape.
 */

import type { DeepsecPlugin, MatcherPlugin } from "@deepsec/core";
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

export const APK_MATCHERS: MatcherPlugin[] = [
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

export function apkPlugin(): DeepsecPlugin {
  return {
    name: "@deepsec/apk",
    matchers: APK_MATCHERS,
    // Note: a `commands` hook is registered by the deepsec CLI package
    // (packages/deepsec/src/commands/apk.ts) since the scanner package
    // doesn't depend on commander. The CLI auto-loads the apk command
    // group when this plugin is in the registry.
  };
}
