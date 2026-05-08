import type { MatcherPlugin } from "../../types.js";
import { regexMatcher } from "../utils.js";

/**
 * WebView with JavaScript bridge. `addJavascriptInterface` + JS-enabled
 * + attacker-controlled URL = RCE. We flag the bridge regardless; the
 * agent confirms the URL provenance.
 */
export const apkWebviewJsinterfaceMatcher: MatcherPlugin = {
  noiseTier: "precise" as const,
  slug: "apk-webview-jsinterface",
  description:
    "WebView JavaScript bridge — `addJavascriptInterface` + JS enabled = RCE if URL is attacker-controlled",
  filePatterns: ["**/jadx/sources/**/*.{java,kt}", "**/apktool/smali/**/*.smali"],
  requires: { tech: ["apk-jadx", "apk-smali"] },
  examples: [
    `webView.addJavascriptInterface(new JsBridge(), "Android");`,
    `webView.getSettings().setJavaScriptEnabled(true);`,
    `@JavascriptInterface public String getToken() { return token; }`,
    `webView.setWebContentsDebuggingEnabled(true);`,
    `invoke-virtual {v0, v1, v2}, Landroid/webkit/WebView;->addJavascriptInterface(Ljava/lang/Object;Ljava/lang/String;)V`,
    `invoke-virtual {v0, v1}, Landroid/webkit/WebSettings;->setJavaScriptEnabled(Z)V`,
  ],
  match(content) {
    return regexMatcher(
      "apk-webview-jsinterface",
      [
        { regex: /\baddJavascriptInterface\s*\(/, label: "addJavascriptInterface call" },
        { regex: /@JavascriptInterface\b/, label: "@JavascriptInterface annotation" },
        {
          regex: /\bsetJavaScriptEnabled\s*\(\s*true\s*\)/,
          label: "JS enabled in WebView",
        },
        {
          regex: /\bsetWebContentsDebuggingEnabled\s*\(\s*true\s*\)/,
          label: "WebView debugging enabled (prod risk)",
        },
        {
          regex: /WebView;->addJavascriptInterface/,
          label: "smali: addJavascriptInterface invocation",
        },
        {
          regex: /WebSettings;->setJavaScriptEnabled\(Z\)V/,
          label: "smali: setJavaScriptEnabled(true) invocation",
        },
      ],
      content,
    );
  },
};
