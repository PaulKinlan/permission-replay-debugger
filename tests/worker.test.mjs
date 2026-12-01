import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import worker from "../src/worker.ts";

const mockEnv = {
  ASSETS: {
    async fetch(request) {
      const url = new URL(request.url);
      const safePath = url.pathname === "/" ? "/index.html" : url.pathname;
      const filePath = path.resolve(process.cwd(), "public", safePath.replace(/^\/+/, ""));
      try {
        const content = await fs.readFile(filePath, "utf8");
        const contentType = safePath.endsWith(".html")
          ? "text/html; charset=utf-8"
          : safePath.endsWith(".css")
            ? "text/css; charset=utf-8"
            : safePath.endsWith(".js")
              ? "application/javascript; charset=utf-8"
              : "application/octet-stream";
        return new Response(content, {
          status: 200,
          headers: { "Content-Type": contentType },
        });
      } catch {
        return new Response("Not Found", { status: 404 });
      }
    },
  },
};

test("GET / and /index.html return CSP frame-ancestors, no X-Frame-Options, and Cache-Control: no-cache", async () => {
  for (const route of ["/", "/index.html"]) {
    const res = await worker.fetch(
      new Request(`https://permission-replay-debugger.kinlan-test.workers.dev${route}`),
      mockEnv,
    );
    assert.equal(res.status, 200);

    const csp = res.headers.get("content-security-policy") || "";
    assert.match(
      csp,
      /frame-ancestors 'self' https:\/\/aifoc\.us https:\/\/\*\.aifoc\.us http:\/\/localhost:\* http:\/\/127\.0\.0\.1:\*/,
    );
    assert.match(csp, /frame-src 'self'/);
    assert.equal(res.headers.get("x-frame-options"), null);
    assert.equal(res.headers.get("cache-control"), "no-cache");
    assert.ok(res.headers.get("permissions-policy"));
    assert.equal(res.headers.get("x-content-type-options"), "nosniff");

    const body = await res.text();
    assert.match(body, /concept-grid/);
    assert.match(body, /3 Things To Try/);
  }
});

test("Static assets (/styles.css, /app.js, /probe-client.js, /lib/*.js) return Cache-Control: no-cache", async () => {
  const assetPaths = [
    "/styles.css",
    "/app.js",
    "/probe-client.js",
    "/lib/perm-journal.js",
    "/lib/syntax-highlight.js",
  ];
  for (const assetPath of assetPaths) {
    const res = await worker.fetch(
      new Request(`https://permission-replay-debugger.kinlan-test.workers.dev${assetPath}`),
      mockEnv,
    );
    assert.equal(res.status, 200, `Expected 200 for ${assetPath}`);
    assert.equal(res.headers.get("cache-control"), "no-cache", `Expected no-cache on ${assetPath}`);
    assert.equal(res.headers.get("x-content-type-options"), "nosniff");
  }
});

test("GET /probe/restricted-policy serves strict Permissions-Policy, Reporting-Endpoints, and no X-Frame-Options", async () => {
  const origin = "https://permission-replay-debugger.kinlan-test.workers.dev";
  const res = await worker.fetch(
    new Request(`${origin}/probe/restricted-policy`),
    mockEnv,
  );
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("x-frame-options"), null);
  assert.equal(
    res.headers.get("permissions-policy"),
    "camera=(), microphone=(), geolocation=(), usb=(), payment=()",
  );
  assert.equal(
    res.headers.get("reporting-endpoints"),
    `perm-endpoint="${origin}/api/report-noop"`,
  );
  const html = await res.text();
  assert.match(html, /\/probe-client\.js/);
  assert.equal(html.includes("innerHTML"), false);
  assert.equal(/<script(?![^>]*\bsrc=)[^>]*>/i.test(html), false);
  assert.equal(/\son[a-z]+\s*=/i.test(html), false);
});

test("POST /api/report-noop returns 204 No Content and rejects GET with 405", async () => {
  const postRes = await worker.fetch(
    new Request("https://permission-replay-debugger.kinlan-test.workers.dev/api/report-noop", {
      method: "POST",
      headers: { "Content-Type": "application/reports+json" },
      body: JSON.stringify([{ type: "permissions-policy-violation", body: { featureId: "camera" } }]),
    }),
    mockEnv,
  );
  assert.equal(postRes.status, 204);

  const getRes = await worker.fetch(
    new Request("https://permission-replay-debugger.kinlan-test.workers.dev/api/report-noop"),
    mockEnv,
  );
  assert.equal(getRes.status, 405);
});
