/**
 * Pure permission journal, ReportingObserver trace correlator, JSONL codec,
 * and policy posture summarizer. Runs identically in Node.js tests and browsers.
 */

export const PERMISSION_PROBES = Object.freeze([
  Object.freeze({
    name: "camera",
    policyDirective: "camera",
    apiSurface: "navigator.mediaDevices.getUserMedia({ video: true })",
    iframeProbe: true,
    description: "Video capture device stream via MediaDevices API.",
  }),
  Object.freeze({
    name: "microphone",
    policyDirective: "microphone",
    apiSurface: "navigator.mediaDevices.getUserMedia({ audio: true })",
    iframeProbe: true,
    description: "Audio capture device stream via MediaDevices API.",
  }),
  Object.freeze({
    name: "geolocation",
    policyDirective: "geolocation",
    apiSurface: "navigator.geolocation.getCurrentPosition()",
    iframeProbe: true,
    description: "Device location coordinates via Geolocation API.",
  }),
  Object.freeze({
    name: "notifications",
    policyDirective: null,
    apiSurface: "Notification.requestPermission()",
    iframeProbe: false,
    description: "Origin notification display permission via Notifications API.",
  }),
  Object.freeze({
    name: "clipboard-read",
    policyDirective: "clipboard-read",
    apiSurface: "navigator.clipboard.readText()",
    iframeProbe: false,
    description: "Asynchronous clipboard read access via Clipboard API.",
  }),
  Object.freeze({
    name: "persistent-storage",
    policyDirective: null,
    apiSurface: "navigator.storage.persist()",
    iframeProbe: false,
    description: "Eviction-exempt origin storage status via StorageManager API.",
  }),
]);

export const PERMISSION_PROBE_NAMES = Object.freeze(
  PERMISSION_PROBES.map((probe) => probe.name),
);

/**
 * Normalize a timestamp input (epoch ms or ISO-8601 string) to ISO-8601 string.
 * @param {number | string | Date | undefined | null} value
 * @returns {string}
 */
export function toIsoTimestamp(value) {
  if (value instanceof Date && Number.isFinite(value.getTime())) {
    return value.toISOString();
  }
  if (typeof value === "number" && Number.isFinite(value)) {
    return new Date(value).toISOString();
  }
  if (typeof value === "string" && value.trim().length > 0) {
    const parsed = Date.parse(value);
    if (Number.isFinite(parsed)) {
      return new Date(parsed).toISOString();
    }
  }
  return new Date().toISOString();
}

/**
 * Convert a timestamp input (epoch ms or ISO-8601 string) to epoch milliseconds.
 * @param {number | string | Date | undefined | null} value
 * @returns {number}
 */
export function toEpochMs(value) {
  if (value instanceof Date) {
    return value.getTime();
  }
  if (typeof value === "number" && Number.isFinite(value)) {
    return value;
  }
  if (typeof value === "string" && value.trim().length > 0) {
    const parsed = Date.parse(value);
    if (Number.isFinite(parsed)) {
      return parsed;
    }
  }
  return Date.now();
}

/**
 * Extract origin from a URL or origin string without throwing on malformed input.
 * @param {string | undefined | null} input
 * @returns {string}
 */
export function normalizeOrigin(input) {
  if (typeof input !== "string") {
    return "unknown";
  }
  const trimmed = input.trim();
  if (!trimmed) {
    return "unknown";
  }
  if (trimmed === "null") {
    return "null";
  }
  try {
    const parsed = new URL(trimmed);
    return parsed.origin === "null" ? "null" : parsed.origin;
  } catch {
    return trimmed;
  }
}

/**
 * Create a deterministic, JSON-serializable permission journal entry.
 * Avoids `undefined` field values so JSONL round-trips remain exact.
 *
 * @param {{
 *   step?: string | number,
 *   toolName?: string,
 *   origin?: string,
 *   permissionName?: string,
 *   state?: string,
 *   source?: string,
 *   detail?: string,
 *   ts?: number | string | Date,
 *   frameUrl?: string | null,
 *   correlationId?: string | null,
 *   id?: string
 * }} input
 */
export function createJournalEntry(input = {}) {
  const stepValue =
    typeof input.step === "number" && Number.isFinite(input.step)
      ? input.step
      : String(input.step ?? "step-00").trim() || "step-00";
  const toolName = String(input.toolName ?? "unknown.tool").trim() || "unknown.tool";
  const origin = normalizeOrigin(input.origin);
  const permissionName =
    String(input.permissionName ?? "unknown").trim().toLowerCase() || "unknown";
  const state = String(input.state ?? "unknown").trim().toLowerCase() || "unknown";
  const source = String(input.source ?? "runtime").trim() || "runtime";
  const detail = typeof input.detail === "string" ? input.detail : String(input.detail ?? "");
  const ts = toIsoTimestamp(input.ts);
  const frameUrl =
    typeof input.frameUrl === "string" && input.frameUrl.trim().length > 0
      ? input.frameUrl.trim()
      : null;
  const correlationId =
    typeof input.correlationId === "string" && input.correlationId.trim().length > 0
      ? input.correlationId.trim()
      : null;
  const id =
    typeof input.id === "string" && input.id.trim().length > 0
      ? input.id.trim()
      : `${ts}|${String(stepValue)}|${toolName}|${permissionName}|${source}`;

  return {
    id,
    step: stepValue,
    toolName,
    origin,
    permissionName,
    state,
    source,
    detail,
    ts,
    frameUrl,
    correlationId,
  };
}

/**
 * Normalize a ReportingObserver report (or JSON-serialized event) into plain fields.
 * Handles both nested `.body` objects and flattened synthetic events.
 *
 * @param {any} event
 */
function normalizeReportEvent(event) {
  const raw = event && typeof event.toJSON === "function" ? event.toJSON() : event || {};
  const rawBody =
    raw.body && typeof raw.body.toJSON === "function"
      ? raw.body.toJSON()
      : raw.body || {};

  const featureId = String(
    rawBody.featureId ??
      rawBody.directive ??
      raw.featureId ??
      raw.directive ??
      "",
  )
    .trim()
    .toLowerCase();

  const url = typeof raw.url === "string" ? raw.url.trim() : "";
  const originInput = raw.origin || url;
  const origin = originInput ? normalizeOrigin(originInput) : "";
  const reportTs = toIsoTimestamp(raw.ts);
  const reportTsMs = toEpochMs(raw.ts);

  return {
    reportType: String(raw.type || "permissions-policy-violation"),
    featureId,
    url,
    origin,
    sourceFile:
      typeof rawBody.sourceFile === "string" && rawBody.sourceFile.length > 0
        ? rawBody.sourceFile
        : typeof raw.sourceFile === "string" && raw.sourceFile.length > 0
          ? raw.sourceFile
          : null,
    lineNumber:
      typeof rawBody.lineNumber === "number"
        ? rawBody.lineNumber
        : typeof raw.lineNumber === "number"
          ? raw.lineNumber
          : null,
    columnNumber:
      typeof rawBody.columnNumber === "number"
        ? rawBody.columnNumber
        : typeof raw.columnNumber === "number"
          ? raw.columnNumber
          : null,
    disposition: String(rawBody.disposition ?? raw.disposition ?? "enforce"),
    message: String(rawBody.message ?? raw.message ?? ""),
    allowAttribute:
      typeof rawBody.allowAttribute === "string" ? rawBody.allowAttribute : null,
    srcAttribute:
      typeof rawBody.srcAttribute === "string" ? rawBody.srcAttribute : null,
    reportTs,
    reportTsMs,
    explicitStep: raw.step ?? null,
    explicitCorrelationId:
      typeof raw.correlationId === "string" && raw.correlationId.trim().length > 0
        ? raw.correlationId.trim()
        : null,
  };
}

/**
 * Determine whether a journal entry's capability matches a policy violation featureId.
 * @param {string} permissionName
 * @param {string} featureId
 * @returns {boolean}
 */
function capabilityMatchesFeature(permissionName, featureId) {
  if (!featureId) {
    return false;
  }
  const normalizedPerm = String(permissionName || "").trim().toLowerCase();
  const normalizedFeature = String(featureId || "").trim().toLowerCase();
  if (normalizedPerm === normalizedFeature) {
    return true;
  }
  const probe = PERMISSION_PROBES.find((p) => p.name === normalizedPerm);
  if (probe && probe.policyDirective === normalizedFeature) {
    return true;
  }
  return false;
}

/**
 * Correlate ReportingObserver `permissions-policy-violation` / `feature-policy-violation`
 * events directly to the initiating tool step ID and origin frame.
 *
 * @param {Array<ReturnType<typeof createJournalEntry> & Record<string, any>>} entries
 * @param {Array<Record<string, any>>} reportEvents
 * @param {{ windowMs?: number, skewBeforeMs?: number }} [options]
 */
export function correlateViolationsToStep(entries = [], reportEvents = [], options = {}) {
  const windowMs =
    typeof options.windowMs === "number" && Number.isFinite(options.windowMs)
      ? options.windowMs
      : 5000;
  const skewBeforeMs =
    typeof options.skewBeforeMs === "number" && Number.isFinite(options.skewBeforeMs)
      ? options.skewBeforeMs
      : 500;

  const clonedEntries = entries.map((entry) => ({
    ...entry,
    violations: Array.isArray(entry.violations) ? [...entry.violations] : [],
    policyEnforced: Boolean(entry.policyEnforced),
  }));

  const correlations = [];
  const unmatchedViolations = [];

  for (const rawEvent of reportEvents) {
    const violation = normalizeReportEvent(rawEvent);
    let bestIndex = -1;
    let bestScore = Number.POSITIVE_INFINITY;
    let bestDeltaMs = 0;

    for (let i = 0; i < clonedEntries.length; i += 1) {
      const entry = clonedEntries[i];

      if (
        violation.explicitCorrelationId &&
        entry.correlationId === violation.explicitCorrelationId
      ) {
        bestIndex = i;
        bestScore = -100000;
        bestDeltaMs = violation.reportTsMs - toEpochMs(entry.ts);
        break;
      }

      if (!capabilityMatchesFeature(entry.permissionName, violation.featureId)) {
        continue;
      }

      const entryOrigin = entry.frameUrl
        ? normalizeOrigin(entry.frameUrl)
        : normalizeOrigin(entry.origin);
      if (
        violation.origin &&
        violation.origin !== "unknown" &&
        entryOrigin !== "unknown" &&
        violation.origin !== entryOrigin
      ) {
        continue;
      }

      const entryTsMs = toEpochMs(entry.ts);
      const deltaMs = violation.reportTsMs - entryTsMs;

      if (deltaMs < -skewBeforeMs || deltaMs > windowMs) {
        continue;
      }

      let score = Math.abs(deltaMs);
      if (deltaMs < 0) {
        score += 10000;
      }
      if (entry.source === "permissions-api") {
        score += 2500;
      }
      if (violation.url && entry.frameUrl) {
        if (violation.url === entry.frameUrl) {
          score -= 100;
        } else if (violation.origin === entryOrigin) {
          score += 50;
        }
      }
      if (
        violation.explicitStep !== null &&
        String(entry.step) === String(violation.explicitStep)
      ) {
        score -= 1000;
      }

      if (score < bestScore) {
        bestScore = score;
        bestIndex = i;
        bestDeltaMs = deltaMs;
      }
    }

    if (bestIndex === -1) {
      unmatchedViolations.push({
        reportType: violation.reportType,
        featureId: violation.featureId,
        origin: violation.origin || "unknown",
        url: violation.url || null,
        disposition: violation.disposition,
        message: violation.message,
        sourceFile: violation.sourceFile,
        lineNumber: violation.lineNumber,
        columnNumber: violation.columnNumber,
        reportTs: violation.reportTs,
      });
      continue;
    }

    const matchedEntry = clonedEntries[bestIndex];
    const linkRecord = {
      step: matchedEntry.step,
      toolName: matchedEntry.toolName,
      entryId: matchedEntry.id,
      origin: matchedEntry.origin,
      frameUrl: matchedEntry.frameUrl ?? (violation.url || null),
      permissionName: matchedEntry.permissionName,
      featureId: violation.featureId,
      reportType: violation.reportType,
      disposition: violation.disposition,
      sourceFile: violation.sourceFile,
      lineNumber: violation.lineNumber,
      columnNumber: violation.columnNumber,
      message: violation.message,
      entryTs: matchedEntry.ts,
      reportTs: violation.reportTs,
      deltaMs: bestDeltaMs,
    };

    const alreadyLinked = matchedEntry.violations.some(
      (existing) =>
        existing.reportTs === linkRecord.reportTs &&
        existing.featureId === linkRecord.featureId &&
        existing.reportType === linkRecord.reportType &&
        existing.message === linkRecord.message,
    );

    if (!alreadyLinked) {
      matchedEntry.violations.push(linkRecord);
    }
    if (linkRecord.disposition === "enforce") {
      matchedEntry.policyEnforced = true;
    }

    correlations.push(linkRecord);
  }

  return {
    entries: clonedEntries,
    correlations,
    unmatchedViolations,
    summary: {
      totalEntries: clonedEntries.length,
      totalViolations: reportEvents.length,
      matchedCount: correlations.length,
      unmatchedCount: unmatchedViolations.length,
    },
  };
}

/**
 * Serialize journal entries into JSON Lines (NDJSON) text.
 * @param {Array<Record<string, any>>} entries
 * @returns {string}
 */
export function serializeJsonl(entries) {
  if (!Array.isArray(entries)) {
    throw new TypeError("serializeJsonl expected an array of journal entries.");
  }
  if (entries.length === 0) {
    return "";
  }
  return `${entries.map((entry) => JSON.stringify(entry)).join("\n")}\n`;
}

/**
 * Parse JSON Lines (NDJSON) text back into journal entry objects.
 * Throws a SyntaxError identifying the 1-based line number on malformed JSON.
 *
 * @param {string} text
 * @returns {Array<Record<string, any>>}
 */
export function parseJsonl(text) {
  if (typeof text !== "string") {
    throw new TypeError("parseJsonl expected a string.");
  }
  const lines = text.split(/\r?\n/);
  const parsed = [];

  for (let i = 0; i < lines.length; i += 1) {
    const trimmed = lines[i].trim();
    if (!trimmed) {
      continue;
    }
    try {
      const value = JSON.parse(trimmed);
      if (!value || typeof value !== "object" || Array.isArray(value)) {
        throw new SyntaxError(`Line ${i + 1}: expected a JSON object.`);
      }
      parsed.push(value);
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      throw new SyntaxError(`Invalid JSONL at line ${i + 1}: ${message}`);
    }
  }

  return parsed;
}

/**
 * Summarize combined browser `navigator.permissions.query()` states and
 * correlated replay journal entries into an observable posture report.
 *
 * @param {Array<{ name: string, state: string, detail?: string }> | Record<string, string | { state?: string }>} permissionStates
 * @param {Array<Record<string, any>>} journalEntries
 */
export function summarizePolicyPosture(permissionStates = [], journalEntries = []) {
  /** @type {Map<string, string>} */
  const stateMap = new Map();

  if (Array.isArray(permissionStates)) {
    for (const item of permissionStates) {
      if (item && typeof item.name === "string") {
        stateMap.set(
          item.name.trim().toLowerCase(),
          String(item.state ?? "unknown").trim().toLowerCase(),
        );
      }
    }
  } else if (permissionStates && typeof permissionStates === "object") {
    for (const [key, val] of Object.entries(permissionStates)) {
      const stateVal =
        val && typeof val === "object" && "state" in val ? val.state : val;
      stateMap.set(
        key.trim().toLowerCase(),
        String(stateVal ?? "unknown").trim().toLowerCase(),
      );
    }
  }

  const orderedNames = [...PERMISSION_PROBE_NAMES];
  for (const name of stateMap.keys()) {
    if (!orderedNames.includes(name)) {
      orderedNames.push(name);
    }
  }
  for (const entry of journalEntries) {
    const perm = String(entry?.permissionName ?? "").trim().toLowerCase();
    if (perm && !orderedNames.includes(perm)) {
      orderedNames.push(perm);
    }
  }

  const countsByState = {
    granted: 0,
    denied: 0,
    prompt: 0,
    unsupported: 0,
    policyBlocked: 0,
    unscanned: 0,
  };

  let totalViolations = 0;
  let totalBlockedSteps = 0;
  let silentPolicyBlocks = 0;
  const originSet = new Set();
  const toolSet = new Set();

  for (const entry of journalEntries) {
    if (entry?.origin && entry.origin !== "unknown") {
      originSet.add(entry.origin);
    }
    if (entry?.toolName) {
      toolSet.add(entry.toolName);
    }
    const vCount = Array.isArray(entry?.violations) ? entry.violations.length : 0;
    totalViolations += vCount;
    const isBlockedOrDenied =
      entry?.state === "policy-blocked" ||
      entry?.policyEnforced === true ||
      vCount > 0;
    if (isBlockedOrDenied) {
      totalBlockedSteps += 1;
    }
    if (
      entry?.source !== "permissions-api" &&
      (entry?.state === "policy-blocked" || entry?.state === "denied") &&
      vCount === 0
    ) {
      silentPolicyBlocks += 1;
    }
  }

  const capabilities = orderedNames.map((name) => {
    const browserState = stateMap.get(name) ?? "unscanned";
    const matchingEntries = journalEntries.filter(
      (entry) => String(entry?.permissionName ?? "").trim().toLowerCase() === name,
    );
    const replayEntries = matchingEntries.filter(
      (entry) => entry?.source !== "permissions-api",
    );
    const policyBlockedCount = matchingEntries.filter(
      (entry) =>
        entry?.state === "policy-blocked" ||
        entry?.policyEnforced === true ||
        (Array.isArray(entry?.violations) && entry.violations.length > 0),
    ).length;
    const violationCount = matchingEntries.reduce(
      (sum, entry) =>
        sum + (Array.isArray(entry?.violations) ? entry.violations.length : 0),
      0,
    );

    let effectivePosture = "unscanned";
    if (policyBlockedCount > 0 || violationCount > 0) {
      effectivePosture = "policy-enforced";
      countsByState.policyBlocked += 1;
    } else if (browserState === "granted") {
      effectivePosture = "allowed";
      countsByState.granted += 1;
    } else if (browserState === "prompt") {
      effectivePosture = "prompt-required";
      countsByState.prompt += 1;
    } else if (browserState === "denied") {
      effectivePosture = "browser-denied";
      countsByState.denied += 1;
    } else if (browserState === "unsupported" || browserState === "unavailable") {
      effectivePosture = "unsupported";
      countsByState.unsupported += 1;
    } else {
      effectivePosture = "unscanned";
      countsByState.unscanned += 1;
    }

    return {
      name,
      browserState,
      journalAttempts: replayEntries.length,
      totalEntries: matchingEntries.length,
      policyBlockedCount,
      violationCount,
      effectivePosture,
    };
  });

  let postureLabel = "unscanned";
  const scannedCount =
    countsByState.granted +
    countsByState.denied +
    countsByState.prompt +
    countsByState.unsupported +
    countsByState.policyBlocked;

  if (scannedCount === 0 && journalEntries.length === 0) {
    postureLabel = "unscanned";
  } else if (countsByState.policyBlocked > 0 && countsByState.granted === 0) {
    postureLabel = "strict-sandbox";
  } else if (
    countsByState.granted > 0 &&
    countsByState.policyBlocked === 0 &&
    countsByState.denied === 0
  ) {
    postureLabel = "permissive";
  } else {
    postureLabel = "mixed-policy";
  }

  return {
    totalProbes: PERMISSION_PROBES.length,
    countsByState,
    capabilities,
    journalStats: {
      totalEntries: journalEntries.length,
      correlatedViolations: totalViolations,
      blockedSteps: totalBlockedSteps,
      silentPolicyBlocks,
      origins: Array.from(originSet),
      tools: Array.from(toolSet),
    },
    postureLabel,
  };
}

export const POLICY_REPLAY_CAPABILITIES = Object.freeze([
  "camera",
  "microphone",
  "geolocation",
  "usb",
  "clipboard-read",
  "payment",
]);

/**
 * Default policy matrix matching `/probe/restricted-policy` strict mode.
 * Values: "deny" (directive=()), "self" (directive=(self)), "report-only" (enforced=(self) + report-only=()).
 * @type {Readonly<Record<string, "deny" | "self" | "report-only">>}
 */
export const DEFAULT_POLICY_MATRIX = Object.freeze({
  camera: "deny",
  microphone: "deny",
  geolocation: "deny",
  usb: "deny",
  "clipboard-read": "self",
  payment: "deny",
});

/**
 * Build Permissions-Policy and optional Permissions-Policy-Report-Only header strings
 * from an editable policy matrix.
 *
 * @param {Record<string, string>} policyMatrix
 * @returns {{ enforced: string, reportOnly: string | null }}
 */
export function buildPermissionsPolicyHeader(policyMatrix = {}) {
  const enforcedParts = [];
  const reportOnlyParts = [];

  for (const cap of POLICY_REPLAY_CAPABILITIES) {
    const rule = String(policyMatrix[cap] ?? DEFAULT_POLICY_MATRIX[cap] ?? "deny").toLowerCase();
    if (rule === "self") {
      enforcedParts.push(`${cap}=(self)`);
    } else if (rule === "report-only") {
      enforcedParts.push(`${cap}=(self)`);
      reportOnlyParts.push(`${cap}=()`);
    } else {
      enforcedParts.push(`${cap}=()`);
    }
  }

  return {
    enforced: enforcedParts.join(", "),
    reportOnly: reportOnlyParts.length > 0 ? reportOnlyParts.join(", ") : null,
  };
}

/**
 * Re-evaluate a recorded journal run against an edited permission policy matrix
 * (including host Permissions-Policy, iframe `allow` delegation, child HTTP policy,
 * and opaque `sandbox="allow-scripts"` mode).
 *
 * Unlike a static snapshot copy, every recorded step is recomputed against the
 * supplied policy rules and compared with its recorded outcome to surface flips.
 *
 * @param {Array<Record<string, any>>} recordedEntries
 * @param {Record<string, string>} policyMatrix
 * @param {{
 *   hostPolicy?: Record<string, string>,
 *   iframeAllow?: Record<string, boolean>,
 *   sandboxed?: boolean,
 *   browserStates?: Record<string, string> | Array<{ name: string, state: string }>
 * }} [options]
 */
export function replayRun(recordedEntries = [], policyMatrix = {}, options = {}) {
  const hostPolicy = options.hostPolicy ?? {};
  const iframeAllow = options.iframeAllow ?? {};
  const sandboxed = Boolean(options.sandboxed);

  /** @type {Map<string, string>} */
  const browserStateMap = new Map();
  if (Array.isArray(options.browserStates)) {
    for (const item of options.browserStates) {
      if (item && typeof item.name === "string") {
        browserStateMap.set(item.name.toLowerCase(), String(item.state ?? "prompt").toLowerCase());
      }
    }
  } else if (options.browserStates && typeof options.browserStates === "object") {
    for (const [k, v] of Object.entries(options.browserStates)) {
      browserStateMap.set(k.toLowerCase(), String(v ?? "prompt").toLowerCase());
    }
  }

  const normalizedMatrix = /** @type {Record<string, "deny" | "self" | "report-only">} */ ({});
  for (const cap of POLICY_REPLAY_CAPABILITIES) {
    const val = String(policyMatrix[cap] ?? DEFAULT_POLICY_MATRIX[cap] ?? "deny").toLowerCase();
    normalizedMatrix[cap] =
      val === "self" ? "self" : val === "report-only" ? "report-only" : "deny";
  }

  const replayedEntries = [];
  const diffs = [];
  let flippedToBlocked = 0;
  let flippedToAllowed = 0;
  let reportOnlyObserved = 0;

  for (const entry of recordedEntries) {
    const cap = String(entry?.permissionName ?? "unknown").trim().toLowerCase();
    const originalState = String(entry?.state ?? "unknown").trim().toLowerCase();
    const isTrackedDirective = Object.prototype.hasOwnProperty.call(normalizedMatrix, cap);

    if (!isTrackedDirective) {
      const preserved = {
        ...entry,
        replayState: originalState,
        replayReason: "Not controlled by Permissions-Policy directives; state unchanged.",
        changed: false,
      };
      replayedEntries.push(preserved);
      continue;
    }

    const hostRule = String(hostPolicy[cap] ?? "self").toLowerCase();
    const frameRule = normalizedMatrix[cap];
    const hasAllowDelegation = iframeAllow[cap] !== undefined ? Boolean(iframeAllow[cap]) : true;
    const baselineBrowserState = browserStateMap.get(cap) ?? "prompt";

    let replayState = originalState;
    let replayReason = "";
    let reportOnlyViolation = false;

    if (hostRule === "deny") {
      replayState = "policy-blocked";
      replayReason = `Host document Permissions-Policy denies ${cap}=(); child iframe allow cannot override.`;
    } else if (sandboxed && !hasAllowDelegation) {
      replayState = "policy-blocked";
      replayReason = `Opaque sandbox="allow-scripts" frame without iframe allow="${cap}" blocks ${cap}.`;
    } else if (!hasAllowDelegation) {
      replayState = "policy-blocked";
      replayReason = `Parent <iframe allow> does not delegate "${cap}" to the child frame.`;
    } else if (frameRule === "deny") {
      replayState = "policy-blocked";
      replayReason = `Child HTTP Permissions-Policy header sets ${cap}=(), overriding parent allow.`;
    } else if (frameRule === "report-only") {
      reportOnlyViolation = true;
      reportOnlyObserved += 1;
      if (sandboxed) {
        replayState = "denied";
        replayReason = `Permissions-Policy-Report-Only records violation; opaque sandbox origin denies persistent grant.`;
      } else if (baselineBrowserState === "granted" || baselineBrowserState === "denied") {
        replayState = baselineBrowserState;
        replayReason = `Permissions-Policy-Report-Only logs violation without blocking; falls through to browser state "${baselineBrowserState}".`;
      } else {
        replayState = "prompt";
        replayReason = `Permissions-Policy-Report-Only logs violation without blocking; call reaches browser permission prompt.`;
      }
    } else {
      // frameRule === "self"
      if (sandboxed) {
        replayState = "denied";
        replayReason = `Child policy allows ${cap}=(self), but opaque sandbox origin ("null") does not match 'self'.`;
      } else if (baselineBrowserState === "granted") {
        replayState = "granted";
        replayReason = `Host, iframe allow, and child ${cap}=(self) permit call; browser state is granted.`;
      } else if (baselineBrowserState === "denied") {
        replayState = "denied";
        replayReason = `Policy headers permit ${cap}=(self), but browser permission state is denied.`;
      } else {
        replayState = "prompt";
        replayReason = `Policy headers permit ${cap}=(self); call proceeds past policy boundary to browser prompt.`;
      }
    }

    const changed = replayState !== originalState;
    if (changed) {
      if (replayState === "policy-blocked") {
        flippedToBlocked += 1;
      } else if (originalState === "policy-blocked" && replayState !== "policy-blocked") {
        flippedToAllowed += 1;
      }
      diffs.push({
        step: entry.step,
        toolName: entry.toolName,
        permissionName: cap,
        originalState,
        replayState,
        reportOnlyViolation,
        reason: replayReason,
      });
    }

    replayedEntries.push({
      ...entry,
      state: replayState,
      originalState,
      replayState,
      replayReason,
      reportOnlyViolation,
      changed,
    });
  }

  return {
    policyMatrix: normalizedMatrix,
    headers: buildPermissionsPolicyHeader(normalizedMatrix),
    sandboxed,
    replayedEntries,
    diffs,
    summary: {
      totalEvaluated: replayedEntries.length,
      changedCount: diffs.length,
      flippedToBlocked,
      flippedToAllowed,
      reportOnlyObserved,
    },
  };
}
