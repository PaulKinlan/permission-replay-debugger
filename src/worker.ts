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

function escapeHtml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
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

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const pathname = url.pathname;

    if (pathname === "/api/report-noop") {
      if (request.method === "OPTIONS") {
        return new Response(null, {
          status: 204,
          headers: {
            Allow: "POST, OPTIONS",
            "Cache-Control": "no-store",
          },
        });
      }

      if (request.method !== "POST") {
        return Response.json(
          { error: "Method Not Allowed. Expected POST application/reports+json." },
          {
            status: 405,
            headers: {
              Allow: "POST, OPTIONS",
              "Cache-Control": "no-store",
            },
          },
        );
      }

      if (request.body) {
        await request.body.cancel();
      }

      return new Response(null, {
        status: 204,
        headers: {
          "Cache-Control": "no-store",
        },
      });
    }

    if (pathname === "/probe/restricted-policy") {
      if (request.method !== "GET" && request.method !== "HEAD") {
        return Response.json(
          { error: "Method Not Allowed." },
          {
            status: 405,
            headers: { Allow: "GET, HEAD" },
          },
        );
      }

      const resolved = resolveProbePolicyHeaders(url.searchParams);
      const reportingHeader = `default="${url.origin}/api/report-noop", perm-endpoint="${url.origin}/api/report-noop"`;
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
        {
          status: 200,
          headers,
        },
      );
    }

    if (pathname === "/api/policy-meta") {
      if (request.method !== "GET" && request.method !== "HEAD") {
        return Response.json(
          { error: "Method Not Allowed." },
          { status: 405, headers: { Allow: "GET, HEAD" } },
        );
      }

      const payload = {
        topLevel: {
          path: "/",
          contentSecurityPolicy: TOP_LEVEL_CSP,
          permissionsPolicy: TOP_LEVEL_PERMISSIONS_POLICY,
        },
        restrictedProbe: {
          path: "/probe/restricted-policy",
          contentSecurityPolicy: PROBE_FRAME_CSP,
          permissionsPolicy: RESTRICTED_FRAME_PERMISSIONS_POLICY,
          reportingEndpoints: `default="${url.origin}/api/report-noop", perm-endpoint="${url.origin}/api/report-noop"`,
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
        return new Response(null, {
          status: assetResponse.status,
          headers,
        });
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
  },
} satisfies ExportedHandler<Env>;
