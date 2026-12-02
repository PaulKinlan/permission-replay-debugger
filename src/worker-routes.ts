const TOP_LEVEL_PERMISSIONS_POLICY =
  "camera=(self), microphone=(self), geolocation=(self), usb=(self), payment=(self), clipboard-read=(self)";

const RESTRICTED_FRAME_PERMISSIONS_POLICY =
  "camera=(), microphone=(), geolocation=(), usb=(), payment=()";

const FRAME_ANCESTORS =
  "frame-ancestors 'self' https://aifoc.us https://*.aifoc.us http://localhost:* http://127.0.0.1:*";

const TOP_LEVEL_CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self' https://fonts.googleapis.com",
  "font-src 'self' https://fonts.gstatic.com",
  "img-src 'self' data:",
  "connect-src 'self'",
  "frame-src 'self'",
  FRAME_ANCESTORS,
  "base-uri 'self'",
  "object-src 'none'",
].join("; ");

const PROBE_FRAME_CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self' https://fonts.googleapis.com",
  "font-src 'self' https://fonts.gstatic.com",
  "img-src 'self' data:",
  "connect-src 'self'",
  FRAME_ANCESTORS,
  "base-uri 'self'",
  "object-src 'none'",
].join("; ");

const POLICY_DIRECTIVES = [
  "camera",
  "microphone",
  "geolocation",
  "usb",
  "payment",
] as const;

const RUN_ID_RE = /^[a-z0-9][a-z0-9_-]{2,63}$/i;
const MAX_REPORT_BYTES = 65536;
export const REPORT_TTL_MS = 24 * 60 * 60 * 1000;

export interface StoredReportInput {
  reportType: string;
  featureId: string;
  disposition: string;
  url: string;
  message: string;
  rawBody: string;
}

export interface StoredReportRow extends StoredReportInput {
  id: number;
  ts: number;
}

export interface SqlStorageLike {
  exec(query: string, ...bindings: unknown[]): Iterable<Record<string, unknown>>;
}

export interface ReportCollectorStubLike {
  recordReports(reports: StoredReportInput[]): Promise<void>;
  listReports(): Promise<StoredReportRow[]>;
  clearReports(): Promise<void>;
}

export interface WorkerEnvLike {
  ASSETS: { fetch(request: Request): Promise<Response> };
  REPORT_COLLECTOR?: {
    idFromName(name: string): unknown;
    get(id: unknown): ReportCollectorStubLike;
  };
}

function truncate(val: string, maxLen: number): string {
  return val.length <= maxLen ? val : val.slice(0, maxLen);
}

export function isValidRunId(runId: string): boolean {
  return RUN_ID_RE.test(runId);
}

export function initReportSchema(sql: SqlStorageLike): void {
  sql.exec(`
    CREATE TABLE IF NOT EXISTS reports (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      ts INTEGER NOT NULL,
      reportType TEXT NOT NULL,
      featureId TEXT NOT NULL,
      disposition TEXT NOT NULL,
      url TEXT NOT NULL,
      message TEXT NOT NULL,
      rawBody TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_reports_ts ON reports(ts DESC);
  `);
}

export function recordReportsSql(
  sql: SqlStorageLike,
  reports: StoredReportInput[],
  now = Date.now(),
): void {
  for (const r of reports.slice(0, 25)) {
    sql.exec(
      `INSERT INTO reports (ts, reportType, featureId, disposition, url, message, rawBody)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
      now,
      truncate(r.reportType, 64),
      truncate(r.featureId, 64),
      truncate(r.disposition, 32),
      truncate(r.url, 512),
      truncate(r.message, 512),
      truncate(r.rawBody, 2048),
    );
  }
  sql.exec(`
    DELETE FROM reports
    WHERE id NOT IN (
      SELECT id FROM reports ORDER BY id DESC LIMIT 100
    )
  `);
}

export function listReportsSql(sql: SqlStorageLike): StoredReportRow[] {
  const cursor = sql.exec(
    `SELECT id, ts, reportType, featureId, disposition, url, message, rawBody
     FROM reports
     ORDER BY id ASC
     LIMIT 100`,
  );
  return [...cursor] as unknown as StoredReportRow[];
}

export function clearReportsSql(sql: SqlStorageLike): void {
  sql.exec(`DELETE FROM reports`);
}

function resolveProbePolicyHeaders(searchParams: URLSearchParams): {
  mode: string;
  enforcedPolicy: string;
  reportOnlyPolicy: string | null;
} {
  const mode = (searchParams.get("policy") || "strict").trim().toLowerCase();
  if (mode === "report-only") {
    return {
      mode: "report-only",
      enforcedPolicy: POLICY_DIRECTIVES.map((d) => `${d}=(self)`).join(", "),
      reportOnlyPolicy: RESTRICTED_FRAME_PERMISSIONS_POLICY,
    };
  }
  if (mode === "camera-only") {
    return {
      mode: "camera-only",
      enforcedPolicy: POLICY_DIRECTIVES.map((d) => (d === "camera" ? `${d}=(self)` : `${d}=()`)).join(", "),
      reportOnlyPolicy: null,
    };
  }
  if (mode === "custom") {
    const allowSet = new Set(
      (searchParams.get("allow") || "")
        .split(",")
        .map((s) => s.trim().toLowerCase())
        .filter(Boolean),
    );
    const reportOnlySet = new Set(
      (searchParams.get("reportOnly") || "")
        .split(",")
        .map((s) => s.trim().toLowerCase())
        .filter(Boolean),
    );
    const enforced = POLICY_DIRECTIVES.map((d) =>
      allowSet.has(d) || reportOnlySet.has(d) ? `${d}=(self)` : `${d}=()`,
    ).join(", ");
    const reportOnlyList = POLICY_DIRECTIVES.filter((d) => reportOnlySet.has(d)).map((d) => `${d}=()`);
    return {
      mode: "custom",
      enforcedPolicy: enforced,
      reportOnlyPolicy: reportOnlyList.length > 0 ? reportOnlyList.join(", ") : null,
    };
  }
  return {
    mode: "strict",
    enforcedPolicy: RESTRICTED_FRAME_PERMISSIONS_POLICY,
    reportOnlyPolicy: null,
  };
}

function escapeHtml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function buildRestrictedProbeHtml(
  origin: string,
  reportingHeader: string,
  enforcedPolicy: string,
  reportOnlyPolicy: string | null,
  mode: string,
): string {
  const reportOnlyLine = reportOnlyPolicy
    ? `\n      <p class="probe-meta">\n        Report-Only: <code>Permissions-Policy-Report-Only: ${escapeHtml(reportOnlyPolicy)}</code>\n      </p>`
    : "";
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Restricted Policy Probe Frame</title>
  <link rel="icon" type="image/svg+xml" href="/favicon.svg">
  <link rel="stylesheet" href="/styles.css">
</head>
<body class="probe-body">
  <main class="probe-shell">
    <header class="probe-header">
      <div class="probe-title-row">
        <span class="badge badge-danger">Permissions-Policy Boundary (${escapeHtml(mode)})</span>
        <code class="mono-pill">/probe/restricted-policy</code>
      </div>
      <p class="probe-meta">
        Document Origin: <code id="probe-origin-value">${escapeHtml(origin)}</code>
      </p>
      <p class="probe-meta">
        Header: <code>Permissions-Policy: ${escapeHtml(enforcedPolicy)}</code>
      </p>${reportOnlyLine}
      <p class="probe-meta">
        Reporting: <code>${escapeHtml(reportingHeader)}</code>
      </p>
    </header>

    <section aria-label="Browser permissionsPolicy runtime check" class="probe-section">
      <h2 class="probe-heading">Document Policy Matrix</h2>
      <ul id="policy-allows-list" class="probe-allows-list"></ul>
    </section>

    <section aria-label="Manual capability triggers" class="probe-section">
      <h2 class="probe-heading">Capability Triggers</h2>
      <div class="probe-actions">
        <button type="button" class="btn btn-sm" data-probe="camera">Camera (getUserMedia)</button>
        <button type="button" class="btn btn-sm" data-probe="microphone">Microphone (getUserMedia)</button>
        <button type="button" class="btn btn-sm" data-probe="geolocation">Geolocation (getCurrentPosition)</button>
        <button type="button" class="btn btn-sm" data-probe="usb">WebUSB (usb.requestDevice)</button>
      </div>
    </section>

    <section aria-label="ReportingObserver local stream" class="probe-section">
      <h2 class="probe-heading">Frame Violation &amp; Attempt Log</h2>
      <pre id="probe-log" class="code-view probe-log" tabindex="0"><code id="probe-log-code">Initializing ReportingObserver inside /probe/restricted-policy...</code></pre>
    </section>
  </main>
  <script type="module" src="/probe-client.js"></script>
</body>
</html>`;
}

function applyBaselineSecurityHeaders(headers: Headers): void {
  headers.set("Content-Security-Policy", TOP_LEVEL_CSP);
  headers.set("Permissions-Policy", TOP_LEVEL_PERMISSIONS_POLICY);
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("Referrer-Policy", "strict-origin-when-cross-origin");
  headers.delete("X-Frame-Options");
}

function isNoCacheStaticAsset(pathname: string): boolean {
  return (
    pathname === "/styles.css" ||
    pathname === "/app.js" ||
    pathname === "/probe-client.js" ||
    (pathname.startsWith("/lib/") && pathname.endsWith(".js"))
  );
}

async function readCappedText(request: Request, maxBytes: number): Promise<string> {
  if (!request.body) return "";
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (!value) continue;
    if (total + value.byteLength > maxBytes) {
      const remaining = maxBytes - total;
      if (remaining > 0) chunks.push(value.subarray(0, remaining));
      await reader.cancel();
      break;
    }
    chunks.push(value);
    total += value.byteLength;
  }
  const merged = new Uint8Array(chunks.reduce((acc, c) => acc + c.byteLength, 0));
  let offset = 0;
  for (const c of chunks) {
    merged.set(c, offset);
    offset += c.byteLength;
  }
  return new TextDecoder().decode(merged);
}

export function parseIncomingReportsPayload(rawText: string): StoredReportInput[] {
  const out: StoredReportInput[] = [];
  const trimmed = rawText.trim();
  if (!trimmed) return out;
  try {
    const parsed = JSON.parse(trimmed) as unknown;
    const list = Array.isArray(parsed) ? parsed : [parsed];
    for (const item of list.slice(0, 25)) {
      if (!item || typeof item !== "object") continue;
      const obj = item as Record<string, unknown>;
      const body = (obj.body as Record<string, unknown> | undefined) ?? obj;
      out.push({
        reportType: String(obj.type ?? "permissions-policy-violation"),
        featureId: String(body.featureId ?? body.directive ?? "unknown"),
        disposition: String(body.disposition ?? "enforce"),
        url: String(obj.url ?? ""),
        message: String(body.message ?? ""),
        rawBody: JSON.stringify(item),
      });
    }
  } catch {
    out.push({
      reportType: "raw-report",
      featureId: "unparsed",
      disposition: "unknown",
      url: "",
      message: "Non-JSON report body",
      rawBody: trimmed.slice(0, 1024),
    });
  }
  return out;
}

async function handleReportCollector(
  request: Request,
  env: WorkerEnvLike,
  runId: string,
): Promise<Response> {
  if (!isValidRunId(runId)) {
    return Response.json({ error: "Invalid runId format." }, { status: 400 });
  }

  if (request.method === "OPTIONS") {
    return new Response(null, {
      status: 204,
      headers: {
        Allow: "GET, POST, DELETE, OPTIONS",
        "Cache-Control": "no-store",
      },
    });
  }

  const stub = env.REPORT_COLLECTOR
    ? env.REPORT_COLLECTOR.get(env.REPORT_COLLECTOR.idFromName(runId))
    : null;

  if (request.method === "POST") {
    const text = await readCappedText(request, MAX_REPORT_BYTES);
    const reports = parseIncomingReportsPayload(text);
    if (stub && reports.length > 0) {
      await stub.recordReports(reports);
    }
    return new Response(null, {
      status: 204,
      headers: { "Cache-Control": "no-store" },
    });
  }

  if (request.method === "GET") {
    const reports = stub ? await stub.listReports() : [];
    return Response.json(
      { runId, count: reports.length, reports },
      {
        headers: {
          "Cache-Control": "no-store",
          "X-Content-Type-Options": "nosniff",
        },
      },
    );
  }

  if (request.method === "DELETE") {
    if (stub) {
      await stub.clearReports();
    }
    return Response.json(
      { ok: true, runId },
      { headers: { "Cache-Control": "no-store" } },
    );
  }

  return Response.json(
    { error: "Method Not Allowed." },
    {
      status: 405,
      headers: {
        Allow: "GET, POST, DELETE, OPTIONS",
        "Cache-Control": "no-store",
      },
    },
  );
}

export async function handleWorkerFetch(
  request: Request,
  env: WorkerEnvLike,
): Promise<Response> {
  const url = new URL(request.url);
  const pathname = url.pathname;

  if (pathname === "/api/report-noop") {
    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: { Allow: "POST, OPTIONS", "Cache-Control": "no-store" },
      });
    }
    if (request.method !== "POST") {
      return Response.json(
        { error: "Method Not Allowed. Expected POST application/reports+json." },
        { status: 405, headers: { Allow: "POST, OPTIONS", "Cache-Control": "no-store" } },
      );
    }
    return handleReportCollector(request, env, "default-session");
  }

  if (pathname.startsWith("/api/report/")) {
    const runId = pathname.slice("/api/report/".length).split("/")[0] || "";
    return handleReportCollector(request, env, runId);
  }

  if (pathname === "/probe/restricted-policy") {
    if (request.method !== "GET" && request.method !== "HEAD") {
      return Response.json(
        { error: "Method Not Allowed." },
        { status: 405, headers: { Allow: "GET, HEAD" } },
      );
    }

    const resolved = resolveProbePolicyHeaders(url.searchParams);
    const runIdParam = url.searchParams.get("runId") || "default-session";
    const runId = isValidRunId(runIdParam) ? runIdParam : "default-session";
    const reportEndpoint = `${url.origin}/api/report/${runId}`;
    const reportingHeader = `default="${reportEndpoint}"`;

    const headers = new Headers({
      "Content-Type": "text/html; charset=utf-8",
      "Permissions-Policy": resolved.enforcedPolicy,
      "Reporting-Endpoints": reportingHeader,
      "Content-Security-Policy": PROBE_FRAME_CSP,
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "strict-origin-when-cross-origin",
      "Cache-Control": "no-store",
    });
    if (resolved.reportOnlyPolicy) {
      headers.set("Permissions-Policy-Report-Only", resolved.reportOnlyPolicy);
    }
    headers.delete("X-Frame-Options");

    if (request.method === "HEAD") {
      return new Response(null, { status: 200, headers });
    }

    return new Response(
      buildRestrictedProbeHtml(
        url.origin,
        reportingHeader,
        resolved.enforcedPolicy,
        resolved.reportOnlyPolicy,
        resolved.mode,
      ),
      { status: 200, headers },
    );
  }

  if (pathname === "/api/policy-meta") {
    if (request.method !== "GET" && request.method !== "HEAD") {
      return Response.json(
        { error: "Method Not Allowed." },
        { status: 405, headers: { Allow: "GET, HEAD" } },
      );
    }

    const runIdParam = url.searchParams.get("runId") || "default-session";
    const runId = isValidRunId(runIdParam) ? runIdParam : "default-session";

    const payload = {
      topLevel: {
        path: "/",
        contentSecurityPolicy: TOP_LEVEL_CSP,
        permissionsPolicy: TOP_LEVEL_PERMISSIONS_POLICY,
      },
      restrictedProbe: {
        path: `/probe/restricted-policy?runId=${runId}`,
        contentSecurityPolicy: PROBE_FRAME_CSP,
        permissionsPolicy: RESTRICTED_FRAME_PERMISSIONS_POLICY,
        reportingEndpoints: `default="${url.origin}/api/report/${runId}"`,
      },
    };

    return Response.json(payload, {
      headers: {
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
      },
    });
  }

  if (pathname === "/" || pathname === "/index.html") {
    if (request.method !== "GET" && request.method !== "HEAD") {
      return Response.json(
        { error: "Method Not Allowed." },
        { status: 405, headers: { Allow: "GET, HEAD" } },
      );
    }

    const assetRequest = new Request(new URL("/index.html", url.origin), {
      method: "GET",
    });
    const assetResponse = await env.ASSETS.fetch(assetRequest);
    const headers = new Headers(assetResponse.headers);
    headers.set("Content-Type", "text/html; charset=utf-8");
    headers.set("Cache-Control", "no-cache");
    applyBaselineSecurityHeaders(headers);

    if (request.method === "HEAD") {
      await assetResponse.body?.cancel();
      return new Response(null, { status: assetResponse.status, headers });
    }

    return new Response(assetResponse.body, {
      status: assetResponse.status,
      headers,
    });
  }

  const assetResponse = await env.ASSETS.fetch(request);
  const headers = new Headers(assetResponse.headers);
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("Referrer-Policy", "strict-origin-when-cross-origin");
  if (isNoCacheStaticAsset(pathname)) {
    headers.set("Cache-Control", "no-cache");
  }

  if (request.method === "HEAD") {
    await assetResponse.body?.cancel();
    return new Response(null, {
      status: assetResponse.status,
      statusText: assetResponse.statusText,
      headers,
    });
  }

  return new Response(assetResponse.body, {
    status: assetResponse.status,
    statusText: assetResponse.statusText,
    headers,
  });
}
