import type { MatcherPlugin } from "../../types.js";
import { regexMatcher } from "../utils.js";

/**
 * ContentProvider implementations exposing raw SQL or unscoped query
 * methods. The risk is twofold: cross-tenant reads via predictable URIs
 * and SQLi via the `selection` arg.
 */
export const apkContentProviderSqlMatcher: MatcherPlugin = {
  noiseTier: "normal" as const,
  slug: "apk-content-provider-sql",
  description: "ContentProvider with raw SQL or unscoped query — cross-tenant + injection risk",
  filePatterns: ["**/jadx/sources/**/*.{java,kt}", "**/apktool/smali/**/*.smali"],
  requires: { tech: ["apk-jadx", "apk-smali"] },
  examples: [
    `public Cursor query(Uri uri, String[] proj, String selection, String[] args, String order) { return db.rawQuery("SELECT * FROM t WHERE " + selection, null); }`,
    `db.execSQL("DELETE FROM users WHERE id = " + uri.getLastPathSegment());`,
    `class MyProvider extends ContentProvider { public Cursor query(Uri u, String[] p, String s, String[] a, String o) { return null; } }`,
    `invoke-virtual {v0, v1}, Landroid/database/sqlite/SQLiteDatabase;->rawQuery(Ljava/lang/String;[Ljava/lang/String;)Landroid/database/Cursor;`,
  ],
  match(content) {
    return regexMatcher(
      "apk-content-provider-sql",
      [
        {
          regex: /class\s+\w+\s+extends\s+ContentProvider\b/,
          label: "ContentProvider subclass — confirm permission gating",
        },
        {
          regex: /\brawQuery\s*\(\s*[^,)]*\+/,
          label: "rawQuery with string concat (SQLi shape)",
        },
        {
          regex: /\bexecSQL\s*\(\s*[^,)]*\+/,
          label: "execSQL with string concat (SQLi shape)",
        },
        {
          regex: /SQLiteDatabase;->rawQuery/,
          label: "smali: rawQuery invocation",
        },
        {
          regex: /SQLiteDatabase;->execSQL/,
          label: "smali: execSQL invocation",
        },
      ],
      content,
    );
  },
};
