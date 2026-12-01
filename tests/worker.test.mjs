import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import worker from "../src/worker.ts";

const mockEnv = {
  ASSETS: {
    async fetch(request) {
      const url = new URL(request.url);
      if (url.pathname === "/index.html") {
        const html = await fs.readFile(
          path.resolve(process.cwd(), "public/index.html"),
          "utf8",
        );
        return new Response(html, {
          status: 200,
          headers: { "Content-Type": "text/html; charset=utf-8" },
        });
      }
      return new Response("Not Found", { status: 404 });
    },
  },
};

test("GET / returns CSP frame-ancestors, frame-src 'self', and baseline Permissions-Policy", async () => {
  const res = await worker.fetch(
    new Request("https://permission-replay-debugger.kinlan-test.workers.dev/"),
    mockEnv,
  );
  assert.equal(res.status, 200);

  const csp = res.headers.get("content-security-policy") || "";
  assert.match(
    csp,
    /frame-ancestors 'self' https:\/\/aifoc\.us https:\/\/\*\.aifoc\.us http:\/\/localhost:\* http:\/\/127\.0\.0\.1:\*/,
  );
  assert.match(csp, /frame-src 'self'/);
  assert.ok(res.headers.get("permissions-policy"));
  assert.equal(res.headers.get("x-content-type-options"), "nosniff");

  const body = await res.text();
  assert.match(body, /concept-grid/);
  assert.match(body, /3 Things To Try/);
});

test("GET /probe/restricted-policy serves strict Permissions-Policy and Reporting-Endpoints", async () => {
  const origin = "https://permission-replay-debugger.kinlan-test.workers.dev";
  const res = await worker.fetch(
    new Request(`${origin}/probe/restricted-policy`),
    mockEnv,
  );
  assert.equal(res.status, 200);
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
