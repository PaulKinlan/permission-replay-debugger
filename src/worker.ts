const TOP_LEVEL_PERMISSIONS_POLICY =
  "camera=(self), microphone=(self), geolocation=(self), usb=(self), payment=(self), clipboard-read=(self)";

const RESTRICTED_FRAME_PERMISSIONS_POLICY =
  "camera=(), microphone=(), geolocation=(), usb=(), payment=()";

const TOP_LEVEL_CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self' https://fonts.googleapis.com",
  "font-src 'self' https://fonts.gstatic.com",
  "img-src 'self' data:",
  "connect-src 'self'",
  "frame-src 'self'",
  "frame-ancestors 'self' https://aifoc.us https://*.aifoc.us http://localhost:* http://127.0.0.1:*",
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
  "frame-ancestors 'self'",
  "base-uri 'self'",
  "object-src 'none'",
].join("; ");

function buildRestrictedProbeHtml(origin: string, reportingHeader: string): string {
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
        <span class="badge badge-danger">Permissions-Policy Boundary</span>
        <code class="mono-pill">/probe/restricted-policy</code>
      </div>
      <p class="probe-meta">
        Origin: <code>${escapeHtml(origin)}</code>
      </p>
      <p class="probe-meta">
        Header: <code>Permissions-Policy: ${escapeHtml(RESTRICTED_FRAME_PERMISSIONS_POLICY)}</code>
      </p>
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

      const reportingHeader = `perm-endpoint="${url.origin}/api/report-noop"`;
      const headers = new Headers({
        "Content-Type": "text/html; charset=utf-8",
        "Permissions-Policy": RESTRICTED_FRAME_PERMISSIONS_POLICY,
        "Reporting-Endpoints": reportingHeader,
        "Content-Security-Policy": PROBE_FRAME_CSP,
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Cache-Control": "no-store",
      });

      if (request.method === "HEAD") {
        return new Response(null, { status: 200, headers });
      }

      return new Response(buildRestrictedProbeHtml(url.origin, reportingHeader), {
        status: 200,
        headers,
      });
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
          reportingEndpoints: `perm-endpoint="${url.origin}/api/report-noop"`,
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
