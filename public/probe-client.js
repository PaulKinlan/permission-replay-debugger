/**
 * Script running inside /probe/restricted-policy iframe.
 * Exercises camera, microphone, geolocation, and WebUSB APIs under the document's
 * HTTP Permissions-Policy header, captures ReportingObserver reports safely via
 * .toJSON(), and forwards correlated events to the parent debugger via postMessage.
 */

import { highlightElement } from "/lib/syntax-highlight.js";

const DIRECTIVES = ["camera", "microphone", "geolocation", "usb", "payment"];
const IS_OPAQUE_ORIGIN = window.location.origin === "null";
const PARENT_TARGET_ORIGIN = IS_OPAQUE_ORIGIN ? "*" : window.location.origin;

const logCodeEl = document.getElementById("probe-log-code");
const allowsListEl = document.getElementById("policy-allows-list");
const originValueEl = document.getElementById("probe-origin-value");
if (originValueEl) {
  originValueEl.textContent = IS_OPAQUE_ORIGIN
    ? 'null (opaque sandbox="allow-scripts")'
    : window.location.origin;
}

/** @type {string[]} */
const logLines = [];
/** @type {{ requestId?: string | null, step?: string | null, toolName?: string | null, correlationId?: string | null } | null} */
let activeAttemptMeta = null;

/**
 * @param {string} line
 */
function appendLogLine(line) {
  const stamp = new Date().toISOString();
  logLines.push(`${stamp}  ${line}`);
  if (logLines.length > 40) {
    logLines.shift();
  }
  if (logCodeEl) {
    highlightElement(logCodeEl, logLines.join("\n"), "wire");
  }
}

/**
 * @param {Record<string, unknown>} payload
 */
function postToParent(payload) {
  if (window.parent && window.parent !== window) {
    window.parent.postMessage(payload, PARENT_TARGET_ORIGIN);
  }
}

function getPolicyObject() {
  const doc = /** @type {any} */ (document);
  return doc.permissionsPolicy ?? doc.featurePolicy ?? null;
}

function inspectAllowsFeatureMatrix() {
  const policy = getPolicyObject();
  return DIRECTIVES.map((directive) => {
    if (!policy || typeof policy.allowsFeature !== "function") {
      return { directive, allowed: null };
    }
    try {
      return { directive, allowed: Boolean(policy.allowsFeature(directive)) };
    } catch {
      return { directive, allowed: null };
    }
  });
}

/**
 * @param {Array<{ directive: string, allowed: boolean | null }>} matrix
 */
function renderAllowsList(matrix) {
  if (!allowsListEl) {
    return;
  }
  const fragment = document.createDocumentFragment();
  for (const item of matrix) {
    const li = document.createElement("li");
    li.className = "probe-allows-item";

    const code = document.createElement("code");
    code.textContent = item.directive;

    const status = document.createElement("span");
    if (item.allowed === false) {
      status.className = "badge badge-danger";
      status.textContent = "blocked by policy";
    } else if (item.allowed === true) {
      status.className = "badge badge-ok";
      status.textContent = "allowed by policy";
    } else {
      status.className = "badge badge-muted";
      status.textContent = "policy API unavailable";
    }

    li.appendChild(code);
    li.appendChild(status);
    fragment.appendChild(li);
  }
  allowsListEl.replaceChildren(fragment);
}

/**
 * Safely convert a ReportingObserver Report object (and nested ReportBody)
 * into a plain structured-cloneable JSON object so postMessage never throws DataCloneError.
 * @param {any} report
 */
function serializeReport(report) {
  const raw =
    report && typeof report.toJSON === "function" ? report.toJSON() : report || {};
  const rawBody = raw.body ?? report?.body ?? {};
  const bodyJson =
    rawBody && typeof rawBody.toJSON === "function"
      ? rawBody.toJSON()
      : rawBody || {};

  const readField = (key) =>
    bodyJson[key] !== undefined ? bodyJson[key] : rawBody[key];

  return {
    type: String(raw.type ?? report?.type ?? "permissions-policy-violation"),
    url: String(raw.url ?? report?.url ?? window.location.href),
    ts: Date.now(),
    body: {
      featureId: readField("featureId") != null ? String(readField("featureId")) : null,
      sourceFile: readField("sourceFile") != null ? String(readField("sourceFile")) : null,
      lineNumber:
        typeof readField("lineNumber") === "number" ? readField("lineNumber") : null,
      columnNumber:
        typeof readField("columnNumber") === "number" ? readField("columnNumber") : null,
      disposition:
        readField("disposition") != null ? String(readField("disposition")) : "enforce",
      message: readField("message") != null ? String(readField("message")) : "",
      allowAttribute:
        readField("allowAttribute") != null ? String(readField("allowAttribute")) : null,
      srcAttribute:
        readField("srcAttribute") != null ? String(readField("srcAttribute")) : null,
    },
  };
}

/**
 * @param {any[]} reports
 * @param {{ step?: string | null, correlationId?: string | null }} [meta]
 */
function handleObservedReports(reports, meta) {
  const effectiveMeta = meta ?? activeAttemptMeta ?? {};
  for (const report of reports) {
    const serialized = serializeReport(report);
    appendLogLine(
      `[ReportingObserver] type=${serialized.type} featureId=${serialized.body.featureId ?? "unknown"} disposition=${serialized.body.disposition} message=${serialized.body.message}`,
    );
    postToParent({
      kind: "probe:violation-report",
      report: {
        ...serialized,
        step: effectiveMeta.step ?? null,
        correlationId: effectiveMeta.correlationId ?? null,
      },
      frameOrigin: window.location.origin,
      frameUrl: window.location.href,
    });
  }
}

/** @type {any} */
let activeObserver = null;
const reportingObserverSupported = "ReportingObserver" in window;

if (reportingObserverSupported) {
  try {
    const ReportingObserverCtor = /** @type {any} */ (window).ReportingObserver;
    activeObserver = new ReportingObserverCtor(
      (/** @type {any[]} */ reports) => {
        handleObservedReports(reports);
      },
      {
        types: ["permissions-policy-violation", "feature-policy-violation"],
        buffered: true,
      },
    );
    activeObserver.observe();
    appendLogLine("ReportingObserver registered for permissions-policy-violation.");
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    appendLogLine(`ReportingObserver registration failed: ${message}`);
  }
} else {
  appendLogLine("ReportingObserver API is unavailable in this browser.");
}

/**
 * @param {number} ms
 */
function waitMs(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * @param {string} capability
 * @param {{ requestId?: string | null, step?: string | null, toolName?: string | null, correlationId?: string | null }} [meta]
 */
async function runCapabilityAttempt(capability, meta = {}) {
  const startedAt = Date.now();
  activeAttemptMeta = meta;
  const policy = getPolicyObject();
  const policyAllows =
    policy && typeof policy.allowsFeature === "function"
      ? Boolean(policy.allowsFeature(capability))
      : null;

  let state = "error";
  let detail = "";

  try {
    if (capability === "camera") {
      if (!navigator.mediaDevices || typeof navigator.mediaDevices.getUserMedia !== "function") {
        state = "unsupported";
        detail = "navigator.mediaDevices.getUserMedia is unavailable in this runtime.";
      } else {
        const stream = await navigator.mediaDevices.getUserMedia({ video: true });
        for (const track of stream.getTracks()) {
          track.stop();
        }
        state = "granted";
        detail = "getUserMedia({ video: true }) resolved and tracks were stopped.";
      }
    } else if (capability === "microphone") {
      if (!navigator.mediaDevices || typeof navigator.mediaDevices.getUserMedia !== "function") {
        state = "unsupported";
        detail = "navigator.mediaDevices.getUserMedia is unavailable in this runtime.";
      } else {
        const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
        for (const track of stream.getTracks()) {
          track.stop();
        }
        state = "granted";
        detail = "getUserMedia({ audio: true }) resolved and tracks were stopped.";
      }
    } else if (capability === "geolocation") {
      if (!navigator.geolocation || typeof navigator.geolocation.getCurrentPosition !== "function") {
        state = "unsupported";
        detail = "navigator.geolocation.getCurrentPosition is unavailable in this runtime.";
      } else {
        const pos = /** @type {GeolocationPosition} */ (
          await new Promise((resolve, reject) => {
            navigator.geolocation.getCurrentPosition(resolve, reject, {
              timeout: 2000,
              maximumAge: 0,
            });
          })
        );
        state = "granted";
        detail = `Position obtained (accuracy ${Math.round(pos.coords.accuracy)}m).`;
      }
    } else if (capability === "usb") {
      const navAny = /** @type {any} */ (navigator);
      if (!navAny.usb || typeof navAny.usb.requestDevice !== "function") {
        state = "unsupported";
        detail = "navigator.usb.requestDevice is unavailable in this browser.";
      } else {
        await navAny.usb.requestDevice({ filters: [] });
        state = "granted";
        detail = "navigator.usb.requestDevice resolved.";
      }
    } else {
      state = "unsupported";
      detail = `Unknown probe capability "${capability}".`;
    }
  } catch (error) {
    if (error && typeof error === "object" && "code" in error && "PERMISSION_DENIED" in error) {
      const geoErr = /** @type {{ code: number, message: string, PERMISSION_DENIED: number }} */ (
        error
      );
      state =
        policyAllows === false || geoErr.code === geoErr.PERMISSION_DENIED
          ? policyAllows === false
            ? "policy-blocked"
            : "denied"
          : "error";
      detail = `GeolocationPositionError(code=${geoErr.code}): ${geoErr.message || "Permission denied"}`;
    } else {
      const name = error instanceof Error ? error.name : "Error";
      const message = error instanceof Error ? error.message : String(error);
      const isPolicyError =
        policyAllows === false ||
        name === "NotAllowedError" ||
        name === "SecurityError";
      state = isPolicyError && policyAllows === false ? "policy-blocked" : isPolicyError ? "denied" : "error";
      detail = `${name}: ${message}`;
    }
  }

  // Drain any synchronously queued reports and wait briefly for async ReportingObserver task delivery.
  if (activeObserver && typeof activeObserver.takeRecords === "function") {
    const queued = activeObserver.takeRecords();
    if (queued.length > 0) {
      handleObservedReports(queued, meta);
    }
  }
  await waitMs(60);
  if (activeObserver && typeof activeObserver.takeRecords === "function") {
    const queuedAfter = activeObserver.takeRecords();
    if (queuedAfter.length > 0) {
      handleObservedReports(queuedAfter, meta);
    }
  }
  activeAttemptMeta = null;

  appendLogLine(`[Attempt] capability=${capability} state=${state} detail=${detail}`);

  const resultPayload = {
    kind: "probe:attempt-result",
    requestId: meta.requestId ?? null,
    step: meta.step ?? "manual-frame-probe",
    toolName: meta.toolName ?? `frame.${capability}_probe`,
    correlationId: meta.correlationId ?? null,
    capability,
    state,
    policyAllows,
    detail,
    ts: startedAt,
    frameOrigin: window.location.origin,
    frameUrl: window.location.href,
  };

  postToParent(resultPayload);
  return resultPayload;
}

const matrix = inspectAllowsFeatureMatrix();
renderAllowsList(matrix);

for (const button of document.querySelectorAll("button[data-probe]")) {
  button.addEventListener("click", () => {
    const capability = button.getAttribute("data-probe");
    if (capability) {
      void runCapabilityAttempt(capability, {
        step: `manual-${capability}`,
        toolName: `iframe.manual_${capability}`,
      });
    }
  });
}

window.addEventListener("message", (event) => {
  if (event.source !== window.parent) {
    return;
  }
  if (!IS_OPAQUE_ORIGIN && event.origin !== window.location.origin) {
    return;
  }
  const data = event.data;
  if (!data || typeof data !== "object") {
    return;
  }
  if (data.kind === "probe:run-attempt" && typeof data.capability === "string") {
    void runCapabilityAttempt(data.capability, {
      requestId: data.requestId ?? null,
      step: data.step ?? "tool-step",
      toolName: data.toolName ?? `agent.${data.capability}`,
      correlationId: data.correlationId ?? null,
    });
  } else if (data.kind === "probe:ping") {
    postToParent({
      kind: "probe:ready",
      reportingObserverSupported,
      allowsMatrix: inspectAllowsFeatureMatrix(),
      frameOrigin: window.location.origin,
      frameUrl: window.location.href,
      opaqueOrigin: IS_OPAQUE_ORIGIN,
    });
  }
});

postToParent({
  kind: "probe:ready",
  reportingObserverSupported,
  allowsMatrix: matrix,
  frameOrigin: window.location.origin,
  frameUrl: window.location.href,
  opaqueOrigin: IS_OPAQUE_ORIGIN,
});
