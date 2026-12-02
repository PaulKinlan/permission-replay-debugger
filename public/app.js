import {
  PERMISSION_PROBES,
  DEFAULT_POLICY_MATRIX,
  buildPermissionsPolicyHeader,
  createJournalEntry,
  correlateViolationsToStep,
  replayRun,
  serializeJsonl,
  parseJsonl,
  summarizePolicyPosture,
} from "/lib/perm-journal.js";
import { highlightElement, tokenizeCode } from "/lib/syntax-highlight.js";

const isEmbedMode = new URLSearchParams(window.location.search).get("embed") === "1";
if (isEmbedMode) {
  document.documentElement.dataset.embed = "1";
}

if (window.parent !== window || isEmbedMode) {
  let lastPostedHeight = 0;
  let heightRaf = 0;
  const postHeight = () => {
    heightRaf = 0;
    const height = Math.ceil(document.documentElement.scrollHeight);
    if (Math.abs(height - lastPostedHeight) >= 4) {
      lastPostedHeight = height;
      window.parent.postMessage({ type: "aifocus:lab-height", height }, "*");
    }
  };
  const scheduleHeightPost = () => {
    if (!heightRaf) {
      heightRaf = window.requestAnimationFrame(postHeight);
    }
  };
  if (typeof ResizeObserver === "function" && document.body) {
    const observer = new ResizeObserver(scheduleHeightPost);
    observer.observe(document.body);
  }
  window.addEventListener("load", scheduleHeightPost);
  scheduleHeightPost();
}

const OPFS_FILENAME = "perm-journal.jsonl";
const SCRIPTED_REPLAY_STEPS = [
  { step: "step-01", toolName: "media.capture_video_frame", capability: "camera" },
  { step: "step-02", toolName: "media.capture_audio_snippet", capability: "microphone" },
  { step: "step-03", toolName: "context.read_geolocation", capability: "geolocation" },
  { step: "step-04", toolName: "hardware.enumerate_usb_device", capability: "usb" },
];

/**
 * @typedef {{ resolve: (value: any) => void, reject: (reason?: any) => void, timer: number }} PendingRequest
 */

function createSessionRunId() {
  const bytes = new Uint8Array(4);
  if (typeof crypto !== "undefined" && typeof crypto.getRandomValues === "function") {
    crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < bytes.length; i += 1) {
      bytes[i] = Math.floor(Math.random() * 256);
    }
  }
  return `run-${Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("")}`;
}

const sessionRunId = createSessionRunId();

const state = {
  runId: sessionRunId,
  permissionStates: PERMISSION_PROBES.map((probe) => ({
    name: /** @type {string} */ (probe.name),
    state: "unscanned",
    detail: "Not queried yet.",
  })),
  /** @type {Map<string, boolean | null>} */
  iframeAllows: new Map(),
  frameReady: false,
  sandboxedFrame: false,
  allowAttrEnabled: true,
  liveProbePath: `/probe/restricted-policy?runId=${sessionRunId}`,
  /** @type {Record<string, "deny" | "self" | "report-only">} */
  policyMatrix: { ...DEFAULT_POLICY_MATRIX },
  /** @type {ReturnType<typeof replayRun> | null} */
  lastReplayResult: null,
  /** @type {boolean | null} */
  reportingObserverSupported: null,
  /** @type {Array<ReturnType<typeof createJournalEntry>>} */
  rawEntries: [],
  /** @type {Array<Record<string, any>>} */
  reportEvents: [],
  /** @type {Array<Record<string, any>>} */
  serverReports: [],
  correlationResult: correlateViolationsToStep([], []),
  opfsAvailable: false,
  opfsMode: "checking",
  persistedJsonl: "",
  wireHeadersText: "Fetching live headers...",
  stepCounter: 0,
  /** @type {Map<string, PendingRequest>} */
  pendingRequests: new Map(),
};

const els = {
  statusOutput: document.getElementById("status-output"),
  embedPolicyNote: document.getElementById("embed-policy-note"),
  kpiPosture: document.getElementById("kpi-posture"),
  kpiEntries: document.getElementById("kpi-entries"),
  kpiEnforced: document.getElementById("kpi-enforced"),
  kpiViolations: document.getElementById("kpi-violations"),
  kpiGaps: document.getElementById("kpi-gaps"),
  kpiOpfs: document.getElementById("kpi-opfs"),
  matrixTbody: document.getElementById("matrix-tbody"),
  correlationTbody: document.getElementById("correlation-tbody"),
  correlationCountBadge: document.getElementById("correlation-count-badge"),
  frameReadyBadge: document.getElementById("frame-ready-badge"),
  frameIsolationBadge: document.getElementById("frame-isolation-badge"),
  probeFrameSrcLabel: document.getElementById("probe-frame-src-label"),
  toggleSandboxFrame: /** @type {HTMLInputElement | null} */ (document.getElementById("toggle-sandbox-frame")),
  toggleAllowAttr: /** @type {HTMLInputElement | null} */ (document.getElementById("toggle-allow-attr")),
  probeFrame: /** @type {HTMLIFrameElement | null} */ (document.getElementById("probe-frame")),
  policyHeaderPreview: document.getElementById("policy-header-preview"),
  replayDiffBadge: document.getElementById("replay-diff-badge"),
  replayDiffTbody: document.getElementById("replay-diff-tbody"),
  btnReplayPolicy: document.getElementById("btn-replay-policy"),
  btnCompareReportOnly: document.getElementById("btn-compare-report-only"),
  btnApplyLivePolicy: document.getElementById("btn-apply-live-policy"),
  btnResetPolicyStrict: document.getElementById("btn-reset-policy-strict"),
  inputImportJsonl: /** @type {HTMLInputElement | null} */ (document.getElementById("input-import-jsonl")),
  textareaImportJsonl: /** @type {HTMLTextAreaElement | null} */ (document.getElementById("textarea-import-jsonl")),
  btnImportJsonl: document.getElementById("btn-import-jsonl"),
  importJsonlStatus: document.getElementById("import-jsonl-status"),
  serverReportCount: document.getElementById("server-report-count"),
  serverRunIdLabel: document.getElementById("server-run-id-label"),
  serverReportsCode: document.getElementById("server-reports-code"),
  btnRefreshServerReports: document.getElementById("btn-refresh-server-reports"),
  btnClearServerReports: document.getElementById("btn-clear-server-reports"),
  journalLineCount: document.getElementById("journal-line-count"),
  jsonlCode: document.getElementById("jsonl-code"),
  diffCode: document.getElementById("diff-code"),
  headersCode: document.getElementById("headers-code"),
  wireHeaderStatus: document.getElementById("wire-header-status"),
  reportsCode: document.getElementById("reports-code"),
  postureCode: document.getElementById("posture-code"),
  postureJsonMeta: document.getElementById("posture-json-meta"),
  btnScanPermissions: document.getElementById("btn-scan-permissions"),
  btnRunReplay: document.getElementById("btn-run-replay"),
  btnPersistOpfs: document.getElementById("btn-persist-opfs"),
  btnReadOpfs: document.getElementById("btn-read-opfs"),
  btnExportJsonl: document.getElementById("btn-export-jsonl"),
  btnCopyJsonl: document.getElementById("btn-copy-jsonl"),
  btnClearJournal: document.getElementById("btn-clear-journal"),
  btnReloadFrame: document.getElementById("btn-reload-frame"),
};

if (els.embedPolicyNote && window.top !== window) {
  els.embedPolicyNote.hidden = false;
}

/** @param {string} message */
function setStatus(message) {
  if (els.statusOutput) {
    els.statusOutput.textContent = message;
  }
}

/**
 * @param {string} text
 * @param {string} variant
 */
function makeBadge(text, variant) {
  const span = document.createElement("span");
  span.className = `badge badge-${variant}`;
  span.textContent = text;
  return span;
}

/** @param {string} value */
function stateBadgeVariant(value) {
  if (value === "granted" || value === "allowed") return "ok";
  if (value === "denied" || value === "policy-blocked" || value === "policy-enforced") {
    return "danger";
  }
  if (value === "prompt" || value === "prompt-required") return "warn";
  return "muted";
}

function nextStepId(prefix = "step") {
  state.stepCounter += 1;
  return `${prefix}-${String(state.stepCounter).padStart(2, "0")}`;
}

function recomputeAndRender() {
  state.correlationResult = correlateViolationsToStep(
    state.rawEntries,
    state.reportEvents,
  );
  const posture = summarizePolicyPosture(
    state.permissionStates,
    state.correlationResult.entries,
  );

  renderKpis(posture);
  renderMatrix(posture);
  renderCorrelations();
  renderJournalAndDiff();
  renderWireInspector(posture);
  renderPolicyHeaderPreview();
  if (state.lastReplayResult) {
    renderPolicyReplayDiff();
  }
}

/** @param {ReturnType<typeof summarizePolicyPosture>} posture */
function renderKpis(posture) {
  if (els.kpiPosture) {
    els.kpiPosture.textContent = posture.postureLabel;
  }
  if (els.kpiEntries) {
    els.kpiEntries.textContent = String(posture.journalStats.totalEntries);
  }
  if (els.kpiEnforced) {
    els.kpiEnforced.textContent = String(posture.journalStats.blockedSteps);
  }
  if (els.kpiViolations) {
    els.kpiViolations.textContent = String(posture.journalStats.correlatedViolations);
  }
  if (els.kpiGaps) {
    els.kpiGaps.textContent = String(posture.journalStats.silentPolicyBlocks);
  }
  if (els.kpiOpfs) {
    els.kpiOpfs.textContent = state.opfsMode;
  }
}

/** @param {ReturnType<typeof summarizePolicyPosture>} posture */
function renderMatrix(posture) {
  if (!els.matrixTbody) return;
  const fragment = document.createDocumentFragment();
  const stateLookup = new Map(state.permissionStates.map((item) => [item.name, item]));

  for (const cap of posture.capabilities) {
    const probeMeta = PERMISSION_PROBES.find((p) => p.name === cap.name);
    const queryItem = stateLookup.get(cap.name);
    const tr = document.createElement("tr");

    // 1. Capability
    const tdName = document.createElement("td");
    const nameCode = document.createElement("code");
    nameCode.textContent = cap.name;
    tdName.appendChild(nameCode);
    if (queryItem?.detail && queryItem.state !== "unscanned") {
      const sub = document.createElement("div");
      sub.className = "probe-detail-note";
      sub.textContent = queryItem.detail;
      tdName.appendChild(sub);
    }

    // 2. Policy Directive
    const tdDirective = document.createElement("td");
    const directive = probeMeta?.policyDirective ?? (cap.name === "usb" ? "usb" : null);
    if (directive) {
      const dirCode = document.createElement("code");
      dirCode.textContent = directive;
      tdDirective.appendChild(dirCode);
    } else {
      const noneSpan = document.createElement("span");
      noneSpan.className = "badge badge-muted";
      noneSpan.textContent = "n/a (origin state)";
      tdDirective.appendChild(noneSpan);
    }

    // 3. Browser Query State
    const tdQuery = document.createElement("td");
    tdQuery.appendChild(
      makeBadge(cap.browserState, stateBadgeVariant(cap.browserState)),
    );

    // 4. Iframe Policy
    const tdIframe = document.createElement("td");
    const policyKey = directive ?? cap.name;
    if (state.iframeAllows.has(policyKey)) {
      const allowed = state.iframeAllows.get(policyKey);
      if (allowed === false) {
        tdIframe.appendChild(makeBadge("blocked ()", "danger"));
      } else if (allowed === true) {
        tdIframe.appendChild(makeBadge("allowed", "ok"));
      } else {
        tdIframe.appendChild(makeBadge("api unavailable", "muted"));
      }
    } else {
      tdIframe.appendChild(makeBadge("not mapped", "muted"));
    }

    // 5. Replay Attempts
    const tdAttempts = document.createElement("td");
    tdAttempts.textContent = String(cap.journalAttempts);

    // 6. Violations
    const tdViolations = document.createElement("td");
    if (cap.violationCount > 0) {
      tdViolations.appendChild(makeBadge(`${cap.violationCount} report`, "danger"));
    } else if (cap.policyBlockedCount > 0) {
      tdViolations.appendChild(makeBadge("0 (silent gap)", "warn"));
    } else {
      tdViolations.textContent = "0";
    }

    // 7. Effective Posture
    const tdEffective = document.createElement("td");
    tdEffective.appendChild(
      makeBadge(cap.effectivePosture, stateBadgeVariant(cap.effectivePosture)),
    );

    tr.append(
      tdName,
      tdDirective,
      tdQuery,
      tdIframe,
      tdAttempts,
      tdViolations,
      tdEffective,
    );
    fragment.appendChild(tr);
  }

  els.matrixTbody.replaceChildren(fragment);
}

function renderCorrelations() {
  if (!els.correlationTbody || !els.correlationCountBadge) return;
  const { correlations, unmatchedViolations } = state.correlationResult;
  const totalLinks = correlations.length;
  els.correlationCountBadge.textContent = `${totalLinks} link${totalLinks === 1 ? "" : "s"}`;
  els.correlationCountBadge.className = `badge ${totalLinks > 0 ? "badge-accent" : "badge-muted"}`;

  if (correlations.length === 0 && unmatchedViolations.length === 0) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 6;
    td.className = "empty-cell";
    td.textContent =
      "No ReportingObserver violations correlated yet. Run Step 2 to execute probes inside /probe/restricted-policy.";
    tr.appendChild(td);
    els.correlationTbody.replaceChildren(tr);
    return;
  }

  const fragment = document.createDocumentFragment();
  for (const link of correlations) {
    const tr = document.createElement("tr");

    const tdStep = document.createElement("td");
    const stepCode = document.createElement("code");
    stepCode.textContent = String(link.step);
    tdStep.appendChild(stepCode);

    const tdTool = document.createElement("td");
    const toolCode = document.createElement("code");
    toolCode.textContent = link.toolName;
    tdTool.appendChild(toolCode);

    const tdFeature = document.createElement("td");
    const featCode = document.createElement("code");
    featCode.textContent = link.featureId;
    tdFeature.appendChild(featCode);

    const tdOrigin = document.createElement("td");
    const framePath = (() => {
      try {
        return link.frameUrl ? new URL(link.frameUrl).pathname : link.origin;
      } catch {
        return link.origin;
      }
    })();
    tdOrigin.textContent = framePath;

    const tdDelta = document.createElement("td");
    tdDelta.textContent = `${link.deltaMs} ms`;

    const tdDisp = document.createElement("td");
    tdDisp.appendChild(makeBadge(link.disposition, "danger"));

    tr.append(tdStep, tdTool, tdFeature, tdOrigin, tdDelta, tdDisp);
    fragment.appendChild(tr);
  }

  for (const unmatched of unmatchedViolations) {
    const tr = document.createElement("tr");
    const tdStep = document.createElement("td");
    tdStep.appendChild(makeBadge("unmatched", "warn"));

    const tdTool = document.createElement("td");
    tdTool.textContent = "(external / manual)";

    const tdFeature = document.createElement("td");
    const featCode = document.createElement("code");
    featCode.textContent = unmatched.featureId || "unknown";
    tdFeature.appendChild(featCode);

    const tdOrigin = document.createElement("td");
    tdOrigin.textContent = unmatched.origin;

    const tdDelta = document.createElement("td");
    tdDelta.textContent = "-";

    const tdDisp = document.createElement("td");
    tdDisp.appendChild(makeBadge(unmatched.disposition, "warn"));

    tr.append(tdStep, tdTool, tdFeature, tdOrigin, tdDelta, tdDisp);
    fragment.appendChild(tr);
  }

  els.correlationTbody.replaceChildren(fragment);
}

/**
 * Compute a simple line-by-line diff between persisted OPFS text and live memory JSONL.
 * @param {string} diskText
 * @param {string} liveText
 */
function computeLineDiff(diskText, liveText) {
  const diskLines = diskText
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);
  const liveLines = liveText
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);

  if (diskLines.length === 0 && liveLines.length === 0) {
    return [
      {
        kind: "muted",
        prefix: "#",
        text: " Both OPFS disk file and in-memory journal are empty.",
      },
    ];
  }

  const m = diskLines.length;
  const n = liveLines.length;
  const dp = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));

  for (let i = m - 1; i >= 0; i -= 1) {
    for (let j = n - 1; j >= 0; j -= 1) {
      if (diskLines[i] === liveLines[j]) {
        dp[i][j] = dp[i + 1][j + 1] + 1;
      } else {
        dp[i][j] = Math.max(dp[i + 1][j], dp[i][j + 1]);
      }
    }
  }

  const diff = [];
  let i = 0;
  let j = 0;
  while (i < m && j < n) {
    if (diskLines[i] === liveLines[j]) {
      diff.push({ kind: "eq", prefix: "=", text: ` ${liveLines[j]}` });
      i += 1;
      j += 1;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      diff.push({ kind: "del", prefix: "-", text: ` ${diskLines[i]}` });
      i += 1;
    } else {
      diff.push({ kind: "add", prefix: "+", text: ` ${liveLines[j]}` });
      j += 1;
    }
  }
  while (i < m) {
    diff.push({ kind: "del", prefix: "-", text: ` ${diskLines[i]}` });
    i += 1;
  }
  while (j < n) {
    diff.push({ kind: "add", prefix: "+", text: ` ${liveLines[j]}` });
    j += 1;
  }
  return diff;
}

function renderJournalAndDiff() {
  const entries = state.correlationResult.entries;
  const jsonlText = serializeJsonl(entries);

  if (els.journalLineCount) {
    els.journalLineCount.textContent = `${entries.length} line${entries.length === 1 ? "" : "s"} (${state.opfsMode})`;
  }

  if (els.jsonlCode) {
    if (entries.length === 0) {
      highlightElement(
        els.jsonlCode,
        "# Empty journal. Scan permissions or replay tool sequence to emit JSONL records.",
        "wire",
      );
    } else {
      const fragment = document.createDocumentFragment();
      const lines = jsonlText.trimEnd().split("\n");
      lines.forEach((line, idx) => {
        const row = document.createElement("span");
        row.className = "tok-line";

        const num = document.createElement("span");
        num.className = "tok-muted";
        num.textContent = `${String(idx + 1).padStart(2, "0")}  `;
        row.appendChild(num);

        for (const token of tokenizeCode(line, "json")) {
          if (token.type === "plain") {
            row.appendChild(document.createTextNode(token.value));
          } else {
            const span = document.createElement("span");
            span.className = `hl-${token.type}`;
            span.textContent = token.value;
            row.appendChild(span);
          }
        }

        fragment.appendChild(row);
      });
      els.jsonlCode.replaceChildren(fragment);
      els.jsonlCode.dataset.highlighted = "true";
    }
  }

  if (els.diffCode) {
    const diffRows = computeLineDiff(state.persistedJsonl, jsonlText);
    const fragment = document.createDocumentFragment();
    for (const row of diffRows) {
      const span = document.createElement("span");
      span.className = `tok-line tok-${row.kind}`;
      span.textContent = `${row.prefix}${row.text}`;
      fragment.appendChild(span);
    }
    els.diffCode.replaceChildren(fragment);
  }
}

/** @param {ReturnType<typeof summarizePolicyPosture>} posture */
function renderWireInspector(posture) {
  if (els.headersCode) {
    highlightElement(els.headersCode, state.wireHeadersText, "wire");
  }
  if (els.reportsCode) {
    highlightElement(
      els.reportsCode,
      JSON.stringify(state.reportEvents, null, 2),
      "json",
    );
  }
  if (els.serverReportsCode) {
    highlightElement(
      els.serverReportsCode,
      JSON.stringify(state.serverReports, null, 2),
      "json",
    );
  }
  if (els.serverReportCount) {
    els.serverReportCount.textContent = `${state.serverReports.length} server report${state.serverReports.length === 1 ? "" : "s"}`;
  }
  if (els.serverRunIdLabel) {
    els.serverRunIdLabel.textContent = `/api/report/${state.runId}`;
  }
  if (els.postureCode) {
    highlightElement(
      els.postureCode,
      JSON.stringify(
        {
          posture,
          correlationSummary: state.correlationResult.summary,
          correlations: state.correlationResult.correlations,
        },
        null,
        2,
      ),
      "json",
    );
  }
  if (els.postureJsonMeta) {
    els.postureJsonMeta.textContent = `${posture.postureLabel} · ${state.correlationResult.summary.matchedCount} matched · ${posture.journalStats.silentPolicyBlocks} silent gap${posture.journalStats.silentPolicyBlocks === 1 ? "" : "s"}`;
  }
}

async function inspectLiveWireHeaders() {
  try {
    const [rootRes, probeRes] = await Promise.all([
      fetch("/", { method: "HEAD", cache: "no-store" }),
      fetch(state.liveProbePath, { method: "HEAD", cache: "no-store" }),
    ]);

    /**
     * @param {string} label
     * @param {Response} res
     */
    const formatHeaders = (label, res) => {
      const keys = [
        "content-type",
        "cache-control",
        "permissions-policy",
        "permissions-policy-report-only",
        "reporting-endpoints",
        "content-security-policy",
        "x-content-type-options",
        "referrer-policy",
      ];
      const lines = [`# ${label} -> HTTP ${res.status}`];
      for (const k of keys) {
        const val = res.headers.get(k);
        if (val) {
          lines.push(`${k}: ${val}`);
        }
      }
      return lines.join("\n");
    };

    state.wireHeadersText = `${formatHeaders("GET /", rootRes)}\n\n${formatHeaders(
      `GET ${state.liveProbePath}`,
      probeRes,
    )}`;

    if (els.wireHeaderStatus) {
      els.wireHeaderStatus.textContent = `HTTP ${rootRes.status} / ${probeRes.status}`;
    }
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    state.wireHeadersText = `# Header fetch error: ${message}`;
    if (els.wireHeaderStatus) {
      els.wireHeaderStatus.textContent = "fetch failed";
    }
  }
  renderWireInspector(
    summarizePolicyPosture(state.permissionStates, state.correlationResult.entries),
  );
}

async function scanLivePermissions() {
  if (!navigator.permissions || typeof navigator.permissions.query !== "function") {
    state.permissionStates = PERMISSION_PROBES.map((probe) => ({
      name: probe.name,
      state: "unsupported",
      detail: "navigator.permissions.query() is unavailable in this browser.",
    }));
    setStatus("navigator.permissions.query() unavailable; marked all probes unsupported.");
    recomputeAndRender();
    return;
  }

  setStatus("Scanning navigator.permissions.query() matrix...");
  const results = [];
  const baseTs = Date.now();

  for (let i = 0; i < PERMISSION_PROBES.length; i += 1) {
    const probe = PERMISSION_PROBES[i];
    try {
      const permStatus = await navigator.permissions.query({
        name: /** @type {PermissionName} */ (probe.name),
      });
      const detail = `navigator.permissions.query({ name: "${probe.name}" }) -> "${permStatus.state}"`;
      results.push({ name: probe.name, state: permStatus.state, detail });

      state.rawEntries.push(
        createJournalEntry({
          step: nextStepId("scan"),
          toolName: "permissions.query",
          origin: window.location.origin,
          permissionName: probe.name,
          state: permStatus.state,
          source: "permissions-api",
          detail,
          ts: baseTs + i,
          frameUrl: window.location.href,
        }),
      );

      permStatus.onchange = () => {
        const updated = state.permissionStates.find((item) => item.name === probe.name);
        if (updated) {
          updated.state = permStatus.state;
          updated.detail = `PermissionStatus change event -> "${permStatus.state}"`;
        }
        state.rawEntries.push(
          createJournalEntry({
            step: nextStepId("perm-change"),
            toolName: "permissions.onchange",
            origin: window.location.origin,
            permissionName: probe.name,
            state: permStatus.state,
            source: "permissions-api",
            detail: `Live permission change observed: ${permStatus.state}`,
            ts: Date.now(),
            frameUrl: window.location.href,
          }),
        );
        recomputeAndRender();
      };
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      results.push({
        name: probe.name,
        state: "unsupported",
        detail: msg,
      });
      state.rawEntries.push(
        createJournalEntry({
          step: nextStepId("scan"),
          toolName: "permissions.query",
          origin: window.location.origin,
          permissionName: probe.name,
          state: "unsupported",
          source: "permissions-api",
          detail: msg,
          ts: baseTs + i,
          frameUrl: window.location.href,
        }),
      );
    }
  }

  state.permissionStates = results;
  setStatus(`Scanned ${results.length} browser permissions without triggering user prompts.`);
  recomputeAndRender();
}

/**
 * @param {{ step: string, toolName: string, capability: string }} params
 */
function sendAttemptToFrame({ step, toolName, capability }) {
  const frameWindow = els.probeFrame?.contentWindow;
  if (!frameWindow) {
    return Promise.reject(new Error("Probe iframe window is not mounted."));
  }

  const requestId = `req-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`;
  const correlationId = `${step}:${capability}:${requestId}`;
  const targetOrigin = state.sandboxedFrame ? "*" : window.location.origin;

  return new Promise((resolve, reject) => {
    const timer = window.setTimeout(() => {
      state.pendingRequests.delete(requestId);
      reject(new Error(`Timed out waiting for ${capability} probe inside ${state.liveProbePath}.`));
    }, 4500);

    state.pendingRequests.set(requestId, { resolve, reject, timer });

    frameWindow.postMessage(
      {
        kind: "probe:run-attempt",
        requestId,
        step,
        toolName,
        capability,
        correlationId,
      },
      targetOrigin,
    );
  });
}

async function ensureFrameReady() {
  if (state.frameReady) {
    return;
  }
  const frameWindow = els.probeFrame?.contentWindow;
  if (frameWindow) {
    frameWindow.postMessage(
      { kind: "probe:ping" },
      state.sandboxedFrame ? "*" : window.location.origin,
    );
  }
  await new Promise((resolve) => setTimeout(resolve, 250));
}

async function runScriptedToolReplay() {
  if (els.btnRunReplay) {
    els.btnRunReplay.setAttribute("disabled", "");
  }
  try {
    await ensureFrameReady();
    setStatus("Executing 4-step tool script inside /probe/restricted-policy...");

    for (const def of SCRIPTED_REPLAY_STEPS) {
      const stepId = nextStepId("tool");
      try {
        await sendAttemptToFrame({
          step: stepId,
          toolName: def.toolName,
          capability: def.capability,
        });
      } catch (error) {
        const msg = error instanceof Error ? error.message : String(error);
        state.rawEntries.push(
          createJournalEntry({
            step: stepId,
            toolName: def.toolName,
            origin: window.location.origin,
            permissionName: def.capability,
            state: "error",
            source: "permissions-policy-iframe",
            detail: msg,
            ts: Date.now(),
            frameUrl: `${window.location.origin}/probe/restricted-policy`,
          }),
        );
        recomputeAndRender();
      }
    }

    setStatus(
      `Replay complete: ${SCRIPTED_REPLAY_STEPS.length} steps recorded, ${state.correlationResult.summary.matchedCount} ReportingObserver violations correlated.`,
    );
    window.setTimeout(() => {
      void refreshServerReports({ silent: true });
    }, 450);
  } finally {
    if (els.btnRunReplay) {
      els.btnRunReplay.removeAttribute("disabled");
    }
  }
}

/**
 * @param {string} capability
 * @param {string} toolName
 */
async function runSingleProbe(capability, toolName) {
  await ensureFrameReady();
  const stepId = nextStepId("tool");
  setStatus(`Running single probe ${capability} (${stepId}) inside /probe/restricted-policy...`);
  try {
    await sendAttemptToFrame({ step: stepId, toolName, capability });
    setStatus(`Completed probe ${capability} (${stepId}).`);
  } catch (error) {
    const msg = error instanceof Error ? error.message : String(error);
    setStatus(`Probe ${capability} error: ${msg}`);
  }
}

async function initOpfsStore() {
  if (!navigator.storage || typeof navigator.storage.getDirectory !== "function") {
    state.opfsAvailable = false;
    state.opfsMode = "memory-fallback";
    recomputeAndRender();
    return;
  }

  try {
    const root = await navigator.storage.getDirectory();
    state.opfsAvailable = true;
    state.opfsMode = "OPFS active";
    try {
      const handle = await root.getFileHandle(OPFS_FILENAME, { create: false });
      const file = await handle.getFile();
      state.persistedJsonl = await file.text();
    } catch {
      // File does not exist yet in OPFS; keep persistedJsonl empty.
      state.persistedJsonl = "";
    }
  } catch {
    state.opfsAvailable = false;
    state.opfsMode = "memory-fallback";
  }

  recomputeAndRender();
}

async function persistJournalToOpfs() {
  const jsonl = serializeJsonl(state.correlationResult.entries);
  if (state.opfsAvailable && navigator.storage?.getDirectory) {
    try {
      const root = await navigator.storage.getDirectory();
      const handle = await root.getFileHandle(OPFS_FILENAME, { create: true });
      const writable = await handle.createWritable();
      await writable.write(jsonl);
      await writable.close();

      const savedFile = await handle.getFile();
      state.persistedJsonl = await savedFile.text();
      const verified = parseJsonl(state.persistedJsonl);
      setStatus(
        `Persisted ${verified.length} JSONL record(s) to OPFS (${OPFS_FILENAME}, ${savedFile.size} bytes).`,
      );
      recomputeAndRender();
      return;
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      state.opfsAvailable = false;
      state.opfsMode = "memory-fallback";
      state.persistedJsonl = jsonl;
      setStatus(`OPFS write failed (${msg}); stored ${state.correlationResult.entries.length} lines in memory fallback.`);
      recomputeAndRender();
      return;
    }
  }

  state.persistedJsonl = jsonl;
  setStatus(
    `OPFS unavailable in this context; stored ${state.correlationResult.entries.length} lines in memory fallback.`,
  );
  recomputeAndRender();
}

async function loadAndRoundTripOpfs() {
  let rawText = state.persistedJsonl;
  if (state.opfsAvailable && navigator.storage?.getDirectory) {
    try {
      const root = await navigator.storage.getDirectory();
      const handle = await root.getFileHandle(OPFS_FILENAME, { create: false });
      const file = await handle.getFile();
      rawText = await file.text();
      state.persistedJsonl = rawText;
    } catch {
      setStatus(`No ${OPFS_FILENAME} file found in OPFS yet. Persist first using Step 3.`);
      recomputeAndRender();
      return;
    }
  }

  if (!rawText.trim()) {
    setStatus("Persisted OPFS journal is empty.");
    recomputeAndRender();
    return;
  }

  try {
    const parsedEntries = parseJsonl(rawText);
    state.rawEntries = parsedEntries.map((entry) =>
      createJournalEntry({
        id: entry.id,
        step: entry.step,
        toolName: entry.toolName,
        origin: entry.origin,
        permissionName: entry.permissionName,
        state: entry.state,
        source: entry.source,
        detail: entry.detail,
        ts: entry.ts,
        frameUrl: entry.frameUrl,
        correlationId: entry.correlationId,
      }),
    );

    const extractedReports = [];
    for (const entry of parsedEntries) {
      const entryAny = /** @type {{ violations?: Array<Record<string, any>> }} */ (entry);
      if (Array.isArray(entryAny.violations)) {
        for (const v of entryAny.violations) {
          extractedReports.push({
            type: v.reportType ?? "permissions-policy-violation",
            url: v.frameUrl ?? entry.frameUrl ?? entry.origin,
            ts: v.reportTs ?? entry.ts,
            correlationId: entry.correlationId ?? null,
            step: entry.step,
            body: {
              featureId: v.featureId,
              disposition: v.disposition,
              message: v.message,
              sourceFile: v.sourceFile,
              lineNumber: v.lineNumber,
              columnNumber: v.columnNumber,
            },
          });
        }
      }
    }
    state.reportEvents = extractedReports;

    setStatus(
      `Loaded and round-trip parsed ${parsedEntries.length} entry line(s) from ${OPFS_FILENAME}.`,
    );
  } catch (error) {
    const msg = error instanceof Error ? error.message : String(error);
    setStatus(`JSONL parse error: ${msg}`);
  }
  recomputeAndRender();
}

function exportJsonlDownload() {
  const jsonl = serializeJsonl(state.correlationResult.entries);
  if (!jsonl) {
    setStatus("Nothing to export: journal is currently empty.");
    return;
  }
  const blob = new Blob([jsonl], { type: "application/x-ndjson;charset=utf-8" });
  const blobUrl = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = blobUrl;
  anchor.download = OPFS_FILENAME;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(blobUrl);
  setStatus(`Exported ${state.correlationResult.entries.length} JSONL line(s) as ${OPFS_FILENAME}.`);
}

async function copyJsonlToClipboard() {
  const jsonl = serializeJsonl(state.correlationResult.entries);
  if (!jsonl) {
    setStatus("Nothing to copy: journal is empty.");
    return;
  }
  try {
    await navigator.clipboard.writeText(jsonl);
    setStatus(`Copied ${state.correlationResult.entries.length} JSONL line(s) to clipboard.`);
  } catch (error) {
    const msg = error instanceof Error ? error.message : String(error);
    setStatus(`Clipboard write blocked (${msg}). Use Export .jsonl instead.`);
  }
}

function clearInMemoryJournal() {
  state.rawEntries = [];
  state.reportEvents = [];
  state.stepCounter = 0;
  setStatus("Cleared in-memory journal. Diff shows delta against persisted OPFS file.");
  recomputeAndRender();
}

function buildProbePathFromMatrix() {
  const allow = [];
  const reportOnly = [];
  for (const [cap, rule] of Object.entries(state.policyMatrix)) {
    if (rule === "self") allow.push(cap);
    else if (rule === "report-only") reportOnly.push(cap);
  }
  const params = new URLSearchParams();
  params.set("runId", state.runId);
  if (allow.length === 0 && reportOnly.length === 0) {
    return `/probe/restricted-policy?${params.toString()}`;
  }
  params.set("policy", "custom");
  if (allow.length > 0) params.set("allow", allow.join(","));
  if (reportOnly.length > 0) params.set("reportOnly", reportOnly.join(","));
  return `/probe/restricted-policy?${params.toString()}`;
}

/**
 * @param {string} rawText
 * @param {string} [sourceLabel]
 */
function importJsonlTrace(rawText, sourceLabel = "pasted text") {
  const trimmed = rawText.trim();
  if (!trimmed) {
    if (els.importJsonlStatus) {
      els.importJsonlStatus.textContent = "Paste JSONL lines or upload a .jsonl file first.";
    }
    setStatus("No JSONL content supplied for import.");
    return;
  }

  try {
    const parsedEntries = parseJsonl(trimmed);
    if (parsedEntries.length === 0) {
      if (els.importJsonlStatus) {
        els.importJsonlStatus.textContent = "No valid JSONL entries found.";
      }
      setStatus("Imported JSONL contained 0 records.");
      return;
    }

    state.rawEntries = parsedEntries.map((entry) =>
      createJournalEntry({
        id: entry.id,
        step: entry.step,
        toolName: entry.toolName,
        origin: entry.origin,
        permissionName: entry.permissionName,
        state: entry.state,
        source: entry.source,
        detail: entry.detail,
        ts: entry.ts,
        frameUrl: entry.frameUrl,
        correlationId: entry.correlationId,
      }),
    );

    const extractedReports = [];
    for (const entry of parsedEntries) {
      const entryAny = /** @type {{ violations?: Array<Record<string, any>> }} */ (entry);
      if (Array.isArray(entryAny.violations)) {
        for (const v of entryAny.violations) {
          extractedReports.push({
            type: v.reportType ?? "permissions-policy-violation",
            url: v.frameUrl ?? entry.frameUrl ?? entry.origin,
            ts: v.reportTs ?? entry.ts,
            correlationId: entry.correlationId ?? null,
            step: entry.step,
            body: {
              featureId: v.featureId,
              disposition: v.disposition,
              message: v.message,
              sourceFile: v.sourceFile,
              lineNumber: v.lineNumber,
              columnNumber: v.columnNumber,
            },
          });
        }
      }
    }
    state.reportEvents = extractedReports;
    state.stepCounter = Math.max(state.stepCounter, parsedEntries.length);

    recomputeAndRender();
    executePolicyReplay();
    if (els.importJsonlStatus) {
      els.importJsonlStatus.textContent = `Imported ${parsedEntries.length} record(s) from ${sourceLabel} and replayed against active policy matrix.`;
    }
    setStatus(
      `Imported ${parsedEntries.length} JSONL record(s) from ${sourceLabel} and re-evaluated with replayRun().`,
    );
  } catch (error) {
    const msg = error instanceof Error ? error.message : String(error);
    if (els.importJsonlStatus) {
      els.importJsonlStatus.textContent = `Import failed: ${msg}`;
    }
    setStatus(`JSONL import error: ${msg}`);
  }
}

function compareEnforcingVsReportOnly() {
  for (const cap of ["camera", "microphone", "geolocation", "usb", "payment"]) {
    state.policyMatrix[cap] = "report-only";
  }
  for (const selectEl of document.querySelectorAll("select[data-policy-cap]")) {
    const cap = selectEl.getAttribute("data-policy-cap");
    if (cap && cap in state.policyMatrix) {
      /** @type {HTMLSelectElement} */ (selectEl).value = state.policyMatrix[cap];
    }
  }
  executePolicyReplay();
  state.liveProbePath = `/probe/restricted-policy?policy=report-only&runId=${encodeURIComponent(state.runId)}`;
  reloadProbeFrameWithSettings();
  setStatus(
    "Switched to Permissions-Policy-Report-Only: replayed trace diff above and loaded report-only live iframe.",
  );
}

/**
 * @param {{ silent?: boolean }} [options]
 */
async function refreshServerReports(options = {}) {
  try {
    const res = await fetch(`/api/report/${encodeURIComponent(state.runId)}`, {
      cache: "no-store",
    });
    if (!res.ok) {
      throw new Error(`HTTP ${res.status}`);
    }
    const payload = /** @type {{ count?: number, reports?: Array<Record<string, any>> }} */ (await res.json());
    state.serverReports = Array.isArray(payload.reports) ? payload.reports : [];
    renderWireInspector(
      summarizePolicyPosture(state.permissionStates, state.correlationResult.entries),
    );
    if (!options.silent) {
      setStatus(
        `Fetched ${state.serverReports.length} server-collected report(s) from /api/report/${state.runId}.`,
      );
    }
  } catch (error) {
    const msg = error instanceof Error ? error.message : String(error);
    if (!options.silent) {
      setStatus(`Failed to load server reports: ${msg}`);
    }
  }
}

async function clearServerReports() {
  try {
    const res = await fetch(`/api/report/${encodeURIComponent(state.runId)}`, {
      method: "DELETE",
      cache: "no-store",
    });
    if (!res.ok) {
      throw new Error(`HTTP ${res.status}`);
    }
    state.serverReports = [];
    renderWireInspector(
      summarizePolicyPosture(state.permissionStates, state.correlationResult.entries),
    );
    setStatus(`Cleared server-collected reports for /api/report/${state.runId}.`);
  } catch (error) {
    const msg = error instanceof Error ? error.message : String(error);
    setStatus(`Failed to clear server reports: ${msg}`);
  }
}

function renderPolicyHeaderPreview() {
  if (!els.policyHeaderPreview) return;
  const built = buildPermissionsPolicyHeader(state.policyMatrix);
  const text = built.reportOnly
    ? `Permissions-Policy: ${built.enforced} | Permissions-Policy-Report-Only: ${built.reportOnly}`
    : `Permissions-Policy: ${built.enforced}`;
  els.policyHeaderPreview.textContent = text;
}

function renderPolicyReplayDiff() {
  if (!els.replayDiffTbody || !els.replayDiffBadge) return;
  const result = state.lastReplayResult;
  if (!result || result.replayedEntries.length === 0) {
    els.replayDiffBadge.textContent = "0 outcome flips";
    els.replayDiffBadge.className = "badge badge-muted";
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 6;
    td.className = "empty-cell";
    td.textContent =
      "Record steps with Step 1 or Step 2, edit any capability policy above, then click Replay Stored Trace Against Policy.";
    tr.appendChild(td);
    els.replayDiffTbody.replaceChildren(tr);
    return;
  }

  const flips = result.summary.changedCount;
  els.replayDiffBadge.textContent = `${flips} outcome flip${flips === 1 ? "" : "s"} (${result.summary.flippedToBlocked} -> blocked, ${result.summary.flippedToAllowed} -> unblocked)`;
  els.replayDiffBadge.className = `badge ${flips > 0 ? "badge-accent" : "badge-muted"}`;

  const fragment = document.createDocumentFragment();
  for (const entry of result.replayedEntries) {
    const tr = document.createElement("tr");
    if (entry.changed) {
      tr.className = "replay-row-changed";
    }

    const tdStep = document.createElement("td");
    const stepCode = document.createElement("code");
    stepCode.textContent = String(entry.step);
    tdStep.appendChild(stepCode);

    const tdCap = document.createElement("td");
    const capCode = document.createElement("code");
    capCode.textContent = entry.permissionName;
    tdCap.appendChild(capCode);

    const tdOrig = document.createElement("td");
    const orig = entry.originalState ?? entry.state;
    tdOrig.appendChild(makeBadge(orig, stateBadgeVariant(orig)));

    const tdReplayed = document.createElement("td");
    tdReplayed.appendChild(makeBadge(entry.replayState, stateBadgeVariant(entry.replayState)));

    const tdStatus = document.createElement("td");
    if (entry.changed) {
      tdStatus.appendChild(makeBadge("flipped", "accent"));
    } else if (entry.reportOnlyViolation) {
      tdStatus.appendChild(makeBadge("report-only", "warn"));
    } else {
      tdStatus.appendChild(makeBadge("unchanged", "muted"));
    }

    const tdReason = document.createElement("td");
    tdReason.textContent = entry.replayReason;

    tr.append(tdStep, tdCap, tdOrig, tdReplayed, tdStatus, tdReason);
    fragment.appendChild(tr);
  }
  els.replayDiffTbody.replaceChildren(fragment);
}

function executePolicyReplay() {
  const sourceEntries =
    state.correlationResult.entries.length > 0
      ? state.correlationResult.entries
      : SCRIPTED_REPLAY_STEPS.map((def, idx) =>
          createJournalEntry({
            step: def.step,
            toolName: def.toolName,
            origin: window.location.origin,
            permissionName: def.capability,
            state: "policy-blocked",
            source: "permissions-policy-iframe",
            detail: "Baseline strict restricted-policy trace",
            ts: Date.now() + idx * 10,
            frameUrl: `${window.location.origin}/probe/restricted-policy`,
          }),
        );

  /** @type {Record<string, boolean>} */
  const iframeAllow = {
    camera: state.allowAttrEnabled,
    microphone: state.allowAttrEnabled,
    geolocation: state.allowAttrEnabled,
    usb: state.allowAttrEnabled,
    "clipboard-read": state.allowAttrEnabled,
    payment: state.allowAttrEnabled,
  };

  state.lastReplayResult = replayRun(sourceEntries, state.policyMatrix, {
    iframeAllow,
    sandboxed: state.sandboxedFrame,
    browserStates: state.permissionStates,
  });

  renderPolicyHeaderPreview();
  renderPolicyReplayDiff();
  setStatus(
    `Policy replay evaluated ${state.lastReplayResult.summary.totalEvaluated} step(s): ${state.lastReplayResult.summary.changedCount} outcome flip(s) (${state.lastReplayResult.summary.reportOnlyObserved} report-only).`,
  );
}

function reloadProbeFrameWithSettings() {
  if (!els.probeFrame) return;
  state.frameReady = false;
  state.iframeAllows.clear();

  if (state.sandboxedFrame) {
    els.probeFrame.setAttribute("sandbox", "allow-scripts");
  } else {
    els.probeFrame.removeAttribute("sandbox");
  }

  if (state.allowAttrEnabled) {
    els.probeFrame.setAttribute("allow", "camera; microphone; geolocation; usb");
  } else {
    els.probeFrame.removeAttribute("allow");
  }

  if (els.frameIsolationBadge) {
    els.frameIsolationBadge.className = state.sandboxedFrame ? "badge badge-warn" : "badge badge-muted";
    els.frameIsolationBadge.textContent = state.sandboxedFrame
      ? 'sandbox="allow-scripts" (opaque null origin)'
      : "same-origin iframe (unsandboxed)";
  }

  if (els.frameReadyBadge) {
    els.frameReadyBadge.className = "badge badge-muted";
    els.frameReadyBadge.textContent = "reloading...";
  }

  const sep = state.liveProbePath.includes("?") ? "&" : "?";
  if (els.probeFrameSrcLabel) {
    els.probeFrameSrcLabel.textContent = state.liveProbePath;
  }
  els.probeFrame.src = `${state.liveProbePath}${sep}t=${Date.now()}`;
  void inspectLiveWireHeaders();
}

window.addEventListener("message", (event) => {
  const fromProbeFrame = els.probeFrame?.contentWindow && event.source === els.probeFrame.contentWindow;
  const originMatches =
    event.origin === window.location.origin ||
    (state.sandboxedFrame && event.origin === "null" && fromProbeFrame);
  if (!originMatches) {
    return;
  }
  const data = event.data;
  if (!data || typeof data !== "object") {
    return;
  }

  if (data.kind === "probe:ready") {
    state.frameReady = true;
    state.reportingObserverSupported = Boolean(data.reportingObserverSupported);
    if (Array.isArray(data.allowsMatrix)) {
      for (const item of data.allowsMatrix) {
        state.iframeAllows.set(item.directive, item.allowed);
      }
    }
    if (els.frameReadyBadge) {
      els.frameReadyBadge.className = "badge badge-ok";
      const originTag = data.opaqueOrigin ? "opaque null" : "same-origin";
      els.frameReadyBadge.textContent = state.reportingObserverSupported
        ? `ready (${originTag}) · ReportingObserver active`
        : `ready (${originTag}) · ReportingObserver unavailable`;
    }
    recomputeAndRender();
    return;
  }

  if (data.kind === "probe:violation-report" && data.report) {
    state.reportEvents.push(data.report);
    recomputeAndRender();
    return;
  }

  if (data.kind === "probe:attempt-result") {
    const entry = createJournalEntry({
      step: data.step ?? nextStepId("frame"),
      toolName: data.toolName ?? `frame.${data.capability}`,
      origin: data.frameOrigin ?? window.location.origin,
      permissionName: data.capability ?? "unknown",
      state: data.state ?? "error",
      source: state.sandboxedFrame ? "sandboxed-policy-iframe" : "permissions-policy-iframe",
      detail: data.detail ?? "",
      ts: data.ts ?? Date.now(),
      frameUrl: data.frameUrl ?? `${window.location.origin}${state.liveProbePath}`,
      correlationId: data.correlationId ?? null,
    });
    state.rawEntries.push(entry);

    if (data.requestId && state.pendingRequests.has(data.requestId)) {
      const pending = state.pendingRequests.get(data.requestId);
      if (pending) {
        window.clearTimeout(pending.timer);
        state.pendingRequests.delete(data.requestId);
        pending.resolve(entry);
      }
    }

    recomputeAndRender();
  }
});

els.toggleSandboxFrame?.addEventListener("change", () => {
  state.sandboxedFrame = Boolean(els.toggleSandboxFrame?.checked);
  reloadProbeFrameWithSettings();
  if (state.lastReplayResult) {
    executePolicyReplay();
  }
});

els.toggleAllowAttr?.addEventListener("change", () => {
  state.allowAttrEnabled = Boolean(els.toggleAllowAttr?.checked);
  reloadProbeFrameWithSettings();
  if (state.lastReplayResult) {
    executePolicyReplay();
  }
});

for (const selectEl of document.querySelectorAll("select[data-policy-cap]")) {
  selectEl.addEventListener("change", () => {
    const cap = selectEl.getAttribute("data-policy-cap");
    const select = /** @type {HTMLSelectElement} */ (selectEl);
    if (cap && (select.value === "deny" || select.value === "self" || select.value === "report-only")) {
      state.policyMatrix[cap] = select.value;
      renderPolicyHeaderPreview();
    }
  });
}

els.btnReplayPolicy?.addEventListener("click", () => {
  executePolicyReplay();
});

els.btnCompareReportOnly?.addEventListener("click", () => {
  compareEnforcingVsReportOnly();
});

els.btnImportJsonl?.addEventListener("click", () => {
  importJsonlTrace(els.textareaImportJsonl?.value ?? "", "textarea");
});

els.inputImportJsonl?.addEventListener("change", async () => {
  const file = els.inputImportJsonl?.files?.[0];
  if (!file) return;
  const text = await file.text();
  if (els.textareaImportJsonl) {
    els.textareaImportJsonl.value = text;
  }
  importJsonlTrace(text, file.name);
});

els.btnRefreshServerReports?.addEventListener("click", () => {
  void refreshServerReports();
});

els.btnClearServerReports?.addEventListener("click", () => {
  void clearServerReports();
});

els.btnApplyLivePolicy?.addEventListener("click", () => {
  state.liveProbePath = buildProbePathFromMatrix();
  reloadProbeFrameWithSettings();
  setStatus(`Applied edited Permissions-Policy to live iframe (${state.liveProbePath}).`);
});

els.btnResetPolicyStrict?.addEventListener("click", () => {
  state.policyMatrix = { ...DEFAULT_POLICY_MATRIX };
  for (const selectEl of document.querySelectorAll("select[data-policy-cap]")) {
    const cap = selectEl.getAttribute("data-policy-cap");
    if (cap && cap in state.policyMatrix) {
      /** @type {HTMLSelectElement} */ (selectEl).value = state.policyMatrix[cap];
    }
  }
  state.liveProbePath = `/probe/restricted-policy?runId=${encodeURIComponent(state.runId)}`;
  renderPolicyHeaderPreview();
  reloadProbeFrameWithSettings();
  setStatus("Reset policy matrix and live probe iframe to strict defaults.");
});

els.btnScanPermissions?.addEventListener("click", () => {
  void scanLivePermissions();
});

els.btnRunReplay?.addEventListener("click", () => {
  void runScriptedToolReplay();
});

els.btnPersistOpfs?.addEventListener("click", () => {
  void persistJournalToOpfs();
});

els.btnReadOpfs?.addEventListener("click", () => {
  void loadAndRoundTripOpfs();
});

els.btnExportJsonl?.addEventListener("click", () => {
  exportJsonlDownload();
});

els.btnCopyJsonl?.addEventListener("click", () => {
  void copyJsonlToClipboard();
});

els.btnClearJournal?.addEventListener("click", () => {
  clearInMemoryJournal();
});

els.btnReloadFrame?.addEventListener("click", () => {
  reloadProbeFrameWithSettings();
});

for (const button of document.querySelectorAll("button[data-single-probe]")) {
  button.addEventListener("click", () => {
    const capability = button.getAttribute("data-single-probe");
    const toolName = button.getAttribute("data-tool") ?? `agent.${capability}`;
    if (capability) {
      void runSingleProbe(capability, toolName);
    }
  });
}

for (const codeEl of document.querySelectorAll("pre.blueprint-code code")) {
  highlightElement(/** @type {HTMLElement} */ (codeEl), undefined, "js");
}

recomputeAndRender();
reloadProbeFrameWithSettings();
void initOpfsStore();
void refreshServerReports({ silent: true });
