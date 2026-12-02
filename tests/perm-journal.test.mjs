import test from "node:test";
import assert from "node:assert/strict";
import {
  PERMISSION_PROBES,
  PERMISSION_PROBE_NAMES,
  DEFAULT_POLICY_MATRIX,
  buildPermissionsPolicyHeader,
  createJournalEntry,
  correlateViolationsToStep,
  replayRun,
  serializeJsonl,
  parseJsonl,
  summarizePolicyPosture,
} from "../public/lib/perm-journal.js";

test("PERMISSION_PROBES covers all 6 required capabilities", () => {
  assert.deepEqual(PERMISSION_PROBE_NAMES, [
    "camera",
    "microphone",
    "geolocation",
    "notifications",
    "clipboard-read",
    "persistent-storage",
  ]);
  assert.equal(PERMISSION_PROBES.length, 6);
  for (const probe of PERMISSION_PROBES) {
    assert.equal(typeof probe.name, "string");
    assert.equal(typeof probe.apiSurface, "string");
    assert.equal(typeof probe.description, "string");
  }
});

test("createJournalEntry normalizes origin, timestamps, and omits undefined keys", () => {
  const epoch = Date.UTC(2026, 11, 1, 20, 0, 0, 125);
  const entry = createJournalEntry({
    step: "step-01",
    toolName: "media.capture_video_frame",
    origin: "https://permission-replay-debugger.kinlan-test.workers.dev/probe/restricted-policy?x=1",
    permissionName: "CAMERA",
    state: "Policy-Blocked",
    source: "permissions-policy-iframe",
    detail: 'NotAllowedError: Permissions policy "camera" blocked.',
    ts: epoch,
    frameUrl: "https://permission-replay-debugger.kinlan-test.workers.dev/probe/restricted-policy",
  });

  assert.equal(entry.step, "step-01");
  assert.equal(entry.toolName, "media.capture_video_frame");
  assert.equal(entry.origin, "https://permission-replay-debugger.kinlan-test.workers.dev");
  assert.equal(entry.permissionName, "camera");
  assert.equal(entry.state, "policy-blocked");
  assert.equal(entry.source, "permissions-policy-iframe");
  assert.equal(entry.ts, "2026-12-01T20:00:00.125Z");
  assert.equal(entry.correlationId, null);
  for (const [key, value] of Object.entries(entry)) {
    assert.notEqual(value, undefined, `field ${key} must not be undefined`);
  }
});

test("correlateViolationsToStep links ReportingObserver events to initiating tool step and origin frame", () => {
  const origin = "https://debugger.example";
  const frameUrl = `${origin}/probe/restricted-policy`;
  const t0 = Date.UTC(2026, 11, 1, 20, 1, 0, 0);

  const entries = [
    createJournalEntry({
      step: "scan-01",
      toolName: "permissions.query",
      origin,
      permissionName: "camera",
      state: "prompt",
      source: "permissions-api",
      detail: "initial scan",
      ts: t0,
      frameUrl: origin,
    }),
    createJournalEntry({
      step: "step-01",
      toolName: "media.capture_video_frame",
      origin,
      permissionName: "camera",
      state: "policy-blocked",
      source: "permissions-policy-iframe",
      detail: "NotAllowedError",
      ts: t0 + 100,
      frameUrl,
    }),
    createJournalEntry({
      step: "step-02",
      toolName: "context.read_geolocation",
      origin,
      permissionName: "geolocation",
      state: "policy-blocked",
      source: "permissions-policy-iframe",
      detail: "GeolocationPositionError(code=1)",
      ts: t0 + 500,
      frameUrl,
    }),
  ];

  // Simulate native-like Report object with .toJSON() returning nested body with .toJSON()
  const nativeLikeCameraReport = {
    toJSON() {
      return {
        type: "permissions-policy-violation",
        url: frameUrl,
        ts: t0 + 125,
        body: {
          toJSON() {
            return {
              featureId: "camera",
              disposition: "enforce",
              sourceFile: `${origin}/probe-client.js`,
              lineNumber: 152,
              columnNumber: 42,
              message: "Permissions policy violation: camera is not allowed in this document.",
            };
          },
        },
      };
    },
  };

  const geoReport = {
    type: "feature-policy-violation",
    url: frameUrl,
    ts: t0 + 540,
    body: {
      featureId: "geolocation",
      disposition: "enforce",
      sourceFile: `${origin}/probe-client.js`,
      lineNumber: 171,
      columnNumber: 30,
      message: "Permissions policy violation: geolocation is not allowed in this document.",
    },
  };

  const unmatchedOriginReport = {
    type: "permissions-policy-violation",
    url: "https://untrusted-other.example/widget",
    ts: t0 + 140,
    body: {
      featureId: "camera",
      disposition: "enforce",
      message: "Different origin violation",
    },
  };

  const result = correlateViolationsToStep(entries, [
    nativeLikeCameraReport,
    geoReport,
    unmatchedOriginReport,
  ]);

  assert.equal(result.summary.matchedCount, 2);
  assert.equal(result.summary.unmatchedCount, 1);

  assert.equal(result.correlations[0].step, "step-01");
  assert.equal(result.correlations[0].toolName, "media.capture_video_frame");
  assert.equal(result.correlations[0].origin, origin);
  assert.equal(result.correlations[0].frameUrl, frameUrl);
  assert.equal(result.correlations[0].featureId, "camera");
  assert.equal(result.correlations[0].deltaMs, 25);

  assert.equal(result.correlations[1].step, "step-02");
  assert.equal(result.correlations[1].featureId, "geolocation");
  assert.equal(result.correlations[1].deltaMs, 40);

  // Passive scan-01 should remain unannotated while step-01 and step-02 hold violations
  assert.equal(result.entries[0].violations.length, 0);
  assert.equal(result.entries[1].violations.length, 1);
  assert.equal(result.entries[1].policyEnforced, true);
  assert.equal(result.entries[2].violations.length, 1);

  // Unmatched violation preserves foreign origin
  assert.equal(result.unmatchedViolations[0].origin, "https://untrusted-other.example");
});

test("correlateViolationsToStep selects closest preceding step when same capability runs twice", () => {
  const origin = "https://debugger.example";
  const frameUrl = `${origin}/probe/restricted-policy`;
  const t0 = Date.UTC(2026, 11, 1, 20, 2, 0, 0);

  const entries = [
    createJournalEntry({
      step: "step-01",
      toolName: "hardware.usb_first",
      origin,
      permissionName: "usb",
      state: "policy-blocked",
      source: "permissions-policy-iframe",
      ts: t0,
      frameUrl,
    }),
    createJournalEntry({
      step: "step-02",
      toolName: "hardware.usb_retry",
      origin,
      permissionName: "usb",
      state: "policy-blocked",
      source: "permissions-policy-iframe",
      ts: t0 + 1000,
      frameUrl,
    }),
  ];

  const reportForRetry = {
    type: "permissions-policy-violation",
    url: frameUrl,
    ts: t0 + 1018,
    body: {
      featureId: "usb",
      disposition: "enforce",
      message: "usb blocked",
    },
  };

  const result = correlateViolationsToStep(entries, [reportForRetry]);
  assert.equal(result.correlations.length, 1);
  assert.equal(result.correlations[0].step, "step-02");
  assert.equal(result.correlations[0].toolName, "hardware.usb_retry");
  assert.equal(result.correlations[0].deltaMs, 18);
});

test("serializeJsonl and parseJsonl perform exact round-trip and reject malformed lines", () => {
  const entries = [
    createJournalEntry({
      step: "step-01",
      toolName: "media.capture_video_frame",
      origin: "https://debugger.example",
      permissionName: "camera",
      state: "policy-blocked",
      source: "permissions-policy-iframe",
      detail: 'Line1\nLine2 with "quotes"',
      ts: "2026-12-01T20:05:00.000Z",
    }),
    createJournalEntry({
      step: "step-02",
      toolName: "permissions.query",
      origin: "https://debugger.example",
      permissionName: "notifications",
      state: "prompt",
      source: "permissions-api",
      detail: "query prompt",
      ts: "2026-12-01T20:05:01.000Z",
    }),
  ];

  const jsonl = serializeJsonl(entries);
  assert.equal(jsonl.endsWith("\n"), true);
  const parsed = parseJsonl(jsonl);
  assert.deepEqual(parsed, entries);

  assert.equal(serializeJsonl([]), "");
  assert.deepEqual(parseJsonl("  \r\n  "), []);

  assert.throws(
    () => parseJsonl(`${jsonl}{not-valid-json\n`),
    /Invalid JSONL at line 3/,
  );
});

test("summarizePolicyPosture merges query states and correlated journal violations", () => {
  const origin = "https://debugger.example";
  const frameUrl = `${origin}/probe/restricted-policy`;
  const t0 = Date.UTC(2026, 11, 1, 20, 10, 0, 0);

  const permissionStates = [
    { name: "camera", state: "prompt" },
    { name: "microphone", state: "prompt" },
    { name: "geolocation", state: "denied" },
    { name: "notifications", state: "prompt" },
    { name: "clipboard-read", state: "unsupported" },
    { name: "persistent-storage", state: "prompt" },
  ];

  const entries = [
    createJournalEntry({
      step: "step-01",
      toolName: "media.capture_video_frame",
      origin,
      permissionName: "camera",
      state: "policy-blocked",
      source: "permissions-policy-iframe",
      ts: t0,
      frameUrl,
    }),
    createJournalEntry({
      step: "step-02",
      toolName: "hardware.enumerate_usb_device",
      origin,
      permissionName: "usb",
      state: "policy-blocked",
      source: "permissions-policy-iframe",
      ts: t0 + 50,
      frameUrl,
    }),
  ];

  const correlated = correlateViolationsToStep(entries, [
    {
      type: "permissions-policy-violation",
      url: frameUrl,
      ts: t0 + 10,
      body: { featureId: "camera", disposition: "enforce", message: "blocked" },
    },
    {
      type: "permissions-policy-violation",
      url: frameUrl,
      ts: t0 + 60,
      body: { featureId: "usb", disposition: "enforce", message: "blocked" },
    },
  ]);

  const summary = summarizePolicyPosture(permissionStates, correlated.entries);
  assert.equal(summary.totalProbes, 6);
  assert.equal(summary.postureLabel, "strict-sandbox");
  assert.equal(summary.countsByState.policyBlocked, 2);
  assert.equal(summary.countsByState.prompt, 3);
  assert.equal(summary.countsByState.denied, 1);
  assert.equal(summary.countsByState.unsupported, 1);
  assert.equal(summary.journalStats.correlatedViolations, 2);
  assert.equal(summary.journalStats.blockedSteps, 2);
  assert.equal(summary.journalStats.silentPolicyBlocks, 0);

  const usbCap = summary.capabilities.find((cap) => cap.name === "usb");
  assert.ok(usbCap);
  assert.equal(usbCap.effectivePosture, "policy-enforced");
  assert.equal(usbCap.violationCount, 1);
});

test("summarizePolicyPosture tracks silent policy denials lacking ReportingObserver records", () => {
  const origin = "https://debugger.example";
  const frameUrl = `${origin}/probe/restricted-policy`;
  const t0 = Date.UTC(2026, 11, 1, 20, 15, 0, 0);

  const entries = [
    createJournalEntry({
      step: "tool-01",
      toolName: "context.read_geolocation",
      origin,
      permissionName: "geolocation",
      state: "policy-blocked",
      source: "permissions-policy-iframe",
      ts: t0,
      frameUrl,
    }),
    createJournalEntry({
      step: "tool-02",
      toolName: "media.capture_video_frame",
      origin,
      permissionName: "camera",
      state: "policy-blocked",
      source: "permissions-policy-iframe",
      ts: t0 + 50,
      frameUrl,
    }),
  ];

  // Only camera emits a ReportingObserver violation; geolocation is silently blocked
  const correlated = correlateViolationsToStep(entries, [
    {
      type: "permissions-policy-violation",
      url: frameUrl,
      ts: t0 + 60,
      body: { featureId: "camera", disposition: "enforce", message: "blocked" },
    },
  ]);

  const summary = summarizePolicyPosture([], correlated.entries);
  assert.equal(summary.journalStats.blockedSteps, 2);
  assert.equal(summary.journalStats.correlatedViolations, 1);
  assert.equal(summary.journalStats.silentPolicyBlocks, 1);
});

test("replayRun genuinely re-evaluates stored traces against edited permission matrices, sandbox mode, and host delegation", () => {
  const origin = "https://debugger.example";
  const entries = [
    createJournalEntry({
      step: "tool-01",
      toolName: "media.capture_video_frame",
      origin,
      permissionName: "camera",
      state: "policy-blocked",
      source: "permissions-policy-iframe",
    }),
    createJournalEntry({
      step: "tool-02",
      toolName: "context.read_geolocation",
      origin,
      permissionName: "geolocation",
      state: "policy-blocked",
      source: "permissions-policy-iframe",
    }),
    createJournalEntry({
      step: "tool-03",
      toolName: "hardware.enumerate_usb_device",
      origin,
      permissionName: "usb",
      state: "policy-blocked",
      source: "permissions-policy-iframe",
    }),
  ];

  // Relax camera to self and geolocation to report-only while keeping usb denied
  const relaxed = replayRun(
    entries,
    { ...DEFAULT_POLICY_MATRIX, camera: "self", geolocation: "report-only", usb: "deny" },
    {
      iframeAllow: { camera: true, geolocation: true, usb: true },
      sandboxed: false,
      browserStates: { camera: "granted", geolocation: "prompt" },
    },
  );

  assert.equal(relaxed.summary.totalEvaluated, 3);
  assert.equal(relaxed.summary.changedCount, 2);
  assert.equal(relaxed.summary.flippedToAllowed, 2);
  assert.equal(relaxed.summary.reportOnlyObserved, 1);
  assert.equal(relaxed.replayedEntries[0].replayState, "granted");
  assert.equal(relaxed.replayedEntries[1].replayState, "prompt");
  assert.equal(relaxed.replayedEntries[1].reportOnlyViolation, true);
  assert.equal(relaxed.replayedEntries[2].replayState, "policy-blocked");

  // Same matrix with sandbox="allow-scripts" (opaque origin) cannot match (self)
  const sandboxed = replayRun(
    entries,
    { ...DEFAULT_POLICY_MATRIX, camera: "self" },
    {
      iframeAllow: { camera: true, geolocation: true, usb: true },
      sandboxed: true,
      browserStates: { camera: "granted" },
    },
  );
  assert.equal(sandboxed.replayedEntries[0].replayState, "denied");
  assert.match(sandboxed.replayedEntries[0].replayReason, /opaque sandbox origin/i);

  // Host policy deny overrides permissive child matrix & iframe allow
  const hostDenied = replayRun(
    entries,
    { ...DEFAULT_POLICY_MATRIX, camera: "self" },
    {
      hostPolicy: { camera: "deny" },
      iframeAllow: { camera: true },
      sandboxed: false,
      browserStates: { camera: "granted" },
    },
  );
  assert.equal(hostDenied.replayedEntries[0].replayState, "policy-blocked");
  assert.match(hostDenied.replayedEntries[0].replayReason, /Host document Permissions-Policy denies/i);

  const built = buildPermissionsPolicyHeader({ ...DEFAULT_POLICY_MATRIX, camera: "self", usb: "report-only" });
  assert.match(built.enforced, /camera=\(self\)/);
  assert.match(built.enforced, /usb=\(self\)/);
  assert.equal(built.reportOnly, "usb=()");
});
