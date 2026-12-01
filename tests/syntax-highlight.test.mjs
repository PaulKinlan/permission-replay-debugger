import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  detectLanguage,
  tokenizeCode,
} from "../public/lib/syntax-highlight.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");

describe("CSP-safe syntax highlighter", () => {
  it("tokenizes JS + HTML setup snippets losslessly with expected token classes", () => {
    const sample = [
      "<!-- 1. Page HTML Setup (public/index.html) -->",
      '<iframe id="probe-frame" src="/probe/restricted-policy" title="Restricted Policy"></iframe>',
      "// Comparison must not misparse as an HTML tag",
      "const withinWindow = deltaMs < 5000 && count >= 1;",
      'const status = await navigator.permissions.query({ name: "camera" });',
    ].join("\n");

    assert.equal(detectLanguage(sample), "js");
    const tokens = tokenizeCode(sample, "js");
    assert.equal(tokens.map((t) => t.value).join(""), sample);

    const types = new Set(tokens.map((t) => t.type));
    assert.ok(types.has("cm"), "Expected comments highlighted");
    assert.ok(types.has("tag"), "Expected HTML tags highlighted");
    assert.ok(types.has("attr"), "Expected HTML attributes highlighted");
    assert.ok(types.has("str"), "Expected strings highlighted");
    assert.ok(types.has("kw"), "Expected JS keywords highlighted");
    assert.ok(types.has("num"), "Expected numbers highlighted");
    assert.ok(types.has("fn"), "Expected function calls highlighted");

    const deltaToken = tokens.find((t) => t.value.includes("deltaMs"));
    assert.equal(deltaToken?.type, "plain");
  });

  it("tokenizes JSON records losslessly with key, string, number, keyword, ok, and deny tokens", () => {
    const sample = JSON.stringify(
      {
        step: "tool-01",
        permissionName: "camera",
        state: "policy-blocked",
        postureLabel: "strict-sandbox",
        silentPolicyBlocks: 1,
        policyEnforced: true,
      },
      null,
      2,
    );

    assert.equal(detectLanguage(sample), "json");
    const tokens = tokenizeCode(sample, "json");
    assert.equal(tokens.map((t) => t.value).join(""), sample);

    assert.ok(tokens.some((t) => t.type === "key" && t.value === '"step"'));
    assert.ok(tokens.some((t) => t.type === "str" && t.value === '"tool-01"'));
    assert.ok(tokens.some((t) => t.type === "deny" && t.value === '"policy-blocked"'));
    assert.ok(tokens.some((t) => t.type === "ok" && t.value === '"strict-sandbox"'));
    assert.ok(tokens.some((t) => t.type === "num" && t.value === "1"));
    assert.ok(tokens.some((t) => t.type === "kw" && t.value === "true"));
  });

  it("tokenizes HTTP policy headers and ReportingObserver logs losslessly", () => {
    const sample = [
      "# GET /probe/restricted-policy -> HTTP 200",
      "permissions-policy: camera=(), microphone=(), geolocation=()",
      'reporting-endpoints: perm-endpoint="https://example.test/api/report-noop"',
      "2026-12-01T22:00:00Z  [ReportingObserver] type=permissions-policy-violation disposition=enforce",
      "2026-12-01T22:00:01Z  [Attempt] capability=camera state=policy-blocked detail=NotAllowedError",
    ].join("\n");

    assert.equal(detectLanguage(sample), "wire");
    const tokens = tokenizeCode(sample, "wire");
    assert.equal(tokens.map((t) => t.value).join(""), sample);

    assert.ok(tokens.some((t) => t.type === "cm" && t.value.startsWith("# GET")));
    assert.ok(tokens.some((t) => t.type === "hdr" && t.value === "permissions-policy:"));
    assert.ok(tokens.some((t) => t.type === "hdr" && t.value === "reporting-endpoints:"));
    assert.ok(tokens.some((t) => t.type === "cm" && t.value === "[ReportingObserver]"));
    assert.ok(tokens.some((t) => t.type === "deny" && t.value === "policy-blocked"));
  });

  it("keeps client code, worker, and HTML free of unsafe HTML/script sinks", () => {
    const jsFiles = [
      "public/lib/syntax-highlight.js",
      "public/lib/perm-journal.js",
      "public/app.js",
      "public/probe-client.js",
      "src/worker.ts",
    ];
    const sinkRe =
      /\b(innerHTML|outerHTML|insertAdjacentHTML|setHTMLUnsafe|createContextualFragment|document\.write|eval)\b|\bnew\s+Function\b|\bsrcdoc\s*=/;

    for (const relPath of jsFiles) {
      const src = fs.readFileSync(path.join(root, relPath), "utf8");
      assert.equal(sinkRe.test(src), false, `Unsafe sink found in ${relPath}`);
    }

    const html = fs.readFileSync(path.join(root, "public/index.html"), "utf8");
    assert.equal(/<script(?![^>]*\bsrc=)[^>]*>/i.test(html), false, "Inline <script> found");
    assert.equal(/\son[a-z]+\s*=/i.test(html), false, "Inline event handler attribute found");
    assert.equal(/\bsrcdoc\s*=/i.test(html), false, "srcdoc attribute found");
  });
});
