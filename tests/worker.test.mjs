import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import {
  handleWorkerFetch,
  initReportSchema,
  recordReportsSql,
  listReportsSql,
  clearReportsSql,
  parseIncomingReportsPayload,
} from "../src/worker-routes.ts";

function createFakeReportCollectorEnv() {
  const buckets = new Map();
  return {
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
    REPORT_COLLECTOR: {
      idFromName(name) {
        return name;
      },
      get(id) {
        if (!buckets.has(id)) {
          buckets.set(id, []);
        }
        return {
          async recordReports(reports) {
            const arr = buckets.get(id);
            for (const r of reports) {
              arr.push({ id: arr.length + 1, ts: Date.now(), ...r });
            }
          },
          async listReports() {
            return [...buckets.get(id)];
          },
          async clearReports() {
            buckets.set(id, []);
          },
        };
      },
    },
  };
}

test("GET / and /index.html return CSP frame-ancestors, no X-Frame-Options, and Cache-Control: no-cache", async () => {
  const mockEnv = createFakeReportCollectorEnv();
  for (const route of ["/", "/index.html"]) {
    const res = await handleWorkerFetch(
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
  const mockEnv = createFakeReportCollectorEnv();
  const assetPaths = [
    "/styles.css",
    "/app.js",
    "/probe-client.js",
    "/lib/perm-journal.js",
    "/lib/syntax-highlight.js",
  ];
  for (const assetPath of assetPaths) {
    const res = await handleWorkerFetch(
      new Request(`https://permission-replay-debugger.kinlan-test.workers.dev${assetPath}`),
      mockEnv,
    );
    assert.equal(res.status, 200, `Expected 200 for ${assetPath}`);
    assert.equal(res.headers.get("cache-control"), "no-cache", `Expected no-cache on ${assetPath}`);
    assert.equal(res.headers.get("x-content-type-options"), "nosniff");
  }
});

test("GET /probe/restricted-policy serves strict Permissions-Policy, nested aifoc.us frame-ancestors CSP, session Reporting-Endpoints, and no X-Frame-Options", async () => {
  const mockEnv = createFakeReportCollectorEnv();
  const origin = "https://permission-replay-debugger.kinlan-test.workers.dev";
  const res = await handleWorkerFetch(
    new Request(`${origin}/probe/restricted-policy?runId=run-12ab34cd`),
    mockEnv,
  );
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("x-frame-options"), null);
  const csp = res.headers.get("content-security-policy") || "";
  assert.match(
    csp,
    /frame-ancestors 'self' https:\/\/aifoc\.us https:\/\/\*\.aifoc\.us http:\/\/localhost:\* http:\/\/127\.0\.0\.1:\*/,
  );
  assert.equal(
    res.headers.get("permissions-policy"),
    "camera=(), microphone=(), geolocation=(), usb=(), payment=()",
  );
  assert.equal(
    res.headers.get("reporting-endpoints"),
    `default="${origin}/api/report/run-12ab34cd"`,
  );
  const html = await res.text();
  assert.match(html, /\/probe-client\.js/);
  assert.equal(html.includes("innerHTML"), false);
  assert.equal(/<script(?![^>]*\bsrc=)[^>]*>/i.test(html), false);
  assert.equal(/\son[a-z]+\s*=/i.test(html), false);
});

test("GET /probe/restricted-policy supports policy=report-only and policy=custom headers", async () => {
  const mockEnv = createFakeReportCollectorEnv();
  const origin = "https://permission-replay-debugger.kinlan-test.workers.dev";
  const roRes = await handleWorkerFetch(
    new Request(`${origin}/probe/restricted-policy?policy=report-only`),
    mockEnv,
  );
  assert.equal(roRes.status, 200);
  assert.equal(
    roRes.headers.get("permissions-policy-report-only"),
    "camera=(), microphone=(), geolocation=(), usb=(), payment=()",
  );

  const customRes = await handleWorkerFetch(
    new Request(`${origin}/probe/restricted-policy?policy=custom&allow=camera&reportOnly=usb`),
    mockEnv,
  );
  assert.equal(customRes.status, 200);
  assert.match(customRes.headers.get("permissions-policy") || "", /camera=\(self\)/);
  assert.match(customRes.headers.get("permissions-policy") || "", /microphone=\(\)/);
  assert.equal(customRes.headers.get("permissions-policy-report-only"), "usb=()");
});

test("POST / GET / DELETE /api/report/:runId collects and clears browser reporting batches via Durable Object", async () => {
  const mockEnv = createFakeReportCollectorEnv();
  const origin = "https://permission-replay-debugger.kinlan-test.workers.dev";
  const runUrl = `${origin}/api/report/run-deadbeef`;

  const postRes = await handleWorkerFetch(
    new Request(runUrl, {
      method: "POST",
      headers: { "Content-Type": "application/reports+json" },
      body: JSON.stringify([
        {
          type: "permissions-policy-violation",
          url: `${origin}/probe/restricted-policy`,
          body: {
            featureId: "camera",
            disposition: "enforce",
            message: "Permissions policy violation: camera is not allowed in this document.",
          },
        },
      ]),
    }),
    mockEnv,
  );
  assert.equal(postRes.status, 204);

  const getRes = await handleWorkerFetch(new Request(runUrl), mockEnv);
  assert.equal(getRes.status, 200);
  const data = await getRes.json();
  assert.equal(data.runId, "run-deadbeef");
  assert.equal(data.count, 1);
  assert.equal(data.reports[0].featureId, "camera");
  assert.equal(data.reports[0].disposition, "enforce");

  const delRes = await handleWorkerFetch(new Request(runUrl, { method: "DELETE" }), mockEnv);
  assert.equal(delRes.status, 200);
  const afterDel = await (await handleWorkerFetch(new Request(runUrl), mockEnv)).json();
  assert.equal(afterDel.count, 0);

  const invalidRes = await handleWorkerFetch(
    new Request(`${origin}/api/report/bad!`),
    mockEnv,
  );
  assert.equal(invalidRes.status, 400);
});

test("ReportCollector SQL helpers initialize schema, record capped reports, list, and clear", () => {
  const rows = [];
  let seq = 0;
  const fakeSql = {
    exec(query, ...bindings) {
      const normalized = query.trim().toUpperCase();
      if (normalized.startsWith("CREATE TABLE")) {
        return [];
      }
      if (normalized.startsWith("INSERT INTO REPORTS")) {
        seq += 1;
        rows.push({
          id: seq,
          ts: bindings[0],
          reportType: bindings[1],
          featureId: bindings[2],
          disposition: bindings[3],
          url: bindings[4],
          message: bindings[5],
          rawBody: bindings[6],
        });
        return [];
      }
      if (normalized.startsWith("DELETE FROM REPORTS") && normalized.includes("LIMIT 100")) {
        if (rows.length > 100) {
          rows.splice(0, rows.length - 100);
        }
        return [];
      }
      if (normalized.startsWith("DELETE FROM REPORTS")) {
        rows.length = 0;
        return [];
      }
      if (normalized.startsWith("SELECT")) {
        return [...rows];
      }
      return [];
    },
  };

  initReportSchema(fakeSql);
  const parsed = parseIncomingReportsPayload(
    JSON.stringify([
      {
        type: "permissions-policy-violation",
        url: "https://example.test/probe/restricted-policy",
        body: { featureId: "usb", disposition: "report", message: "Report-Only violation" },
      },
    ]),
  );
  assert.equal(parsed.length, 1);
  assert.equal(parsed[0].featureId, "usb");

  recordReportsSql(fakeSql, parsed, 1710000000000);
  const listed = listReportsSql(fakeSql);
  assert.equal(listed.length, 1);
  assert.equal(listed[0].disposition, "report");

  clearReportsSql(fakeSql);
  assert.equal(listReportsSql(fakeSql).length, 0);
});

test("wrangler.jsonc configures REPORT_COLLECTOR DO + run_worker_first and index.html includes .jsonl importer & responsive diagram", async () => {
  const wranglerText = await fs.readFile(path.resolve(process.cwd(), "wrangler.jsonc"), "utf8");
  const config = JSON.parse(wranglerText);
  const routes = config.assets?.run_worker_first || [];
  for (const expected of ["/", "/index.html", "/styles.css", "/app.js", "/probe-client.js", "/lib/*", "/probe/*", "/api/*"]) {
    assert.ok(routes.includes(expected), `Expected run_worker_first to include ${expected}`);
  }
  assert.equal(config.durable_objects?.bindings?.[0]?.name, "REPORT_COLLECTOR");
  assert.deepEqual(config.migrations?.[0]?.new_sqlite_classes, ["ReportCollector"]);

  const indexHtml = await fs.readFile(path.resolve(process.cwd(), "public/index.html"), "utf8");
  assert.match(indexHtml, /class="diagram-card"/);
  assert.match(indexHtml, /id="input-import-jsonl"/);
  assert.match(indexHtml, /id="textarea-import-jsonl"/);
  assert.match(indexHtml, /id="btn-import-jsonl"/);
  assert.match(indexHtml, /id="btn-compare-report-only"/);
  assert.match(indexHtml, /id="server-reports-code"/);
  assert.equal(/<svg[\s\S]*?<text\b/i.test(indexHtml), false, "index.html must not embed <text> inside <svg>");
  assert.equal(/\.innerHTML\s*=/.test(indexHtml), false);
  assert.equal(/\son[a-z]+\s*=/i.test(indexHtml), false);
});

test("POST /api/report-noop returns 204 No Content and rejects GET with 405", async () => {
  const mockEnv = createFakeReportCollectorEnv();
  const postRes = await handleWorkerFetch(
    new Request("https://permission-replay-debugger.kinlan-test.workers.dev/api/report-noop", {
      method: "POST",
      headers: { "Content-Type": "application/reports+json" },
      body: JSON.stringify([{ type: "permissions-policy-violation", body: { featureId: "camera" } }]),
    }),
    mockEnv,
  );
  assert.equal(postRes.status, 204);

  const getRes = await handleWorkerFetch(
    new Request("https://permission-replay-debugger.kinlan-test.workers.dev/api/report-noop"),
    mockEnv,
  );
  assert.equal(getRes.status, 405);
});
