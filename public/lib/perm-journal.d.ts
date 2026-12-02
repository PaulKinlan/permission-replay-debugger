export interface PermissionProbeDefinition {
  readonly name:
    | "camera"
    | "microphone"
    | "geolocation"
    | "notifications"
    | "clipboard-read"
    | "persistent-storage";
  readonly policyDirective: string | null;
  readonly apiSurface: string;
  readonly iframeProbe: boolean;
  readonly description: string;
}

export interface JournalEntryInput {
  step?: string | number;
  toolName?: string;
  origin?: string;
  permissionName?: string;
  state?: string;
  source?: string;
  detail?: string;
  ts?: number | string | Date;
  frameUrl?: string | null;
  correlationId?: string | null;
  id?: string;
}

export interface JournalEntry {
  id: string;
  step: string | number;
  toolName: string;
  origin: string;
  permissionName: string;
  state: string;
  source: string;
  detail: string;
  ts: string;
  frameUrl: string | null;
  correlationId: string | null;
}

export interface CorrelatedViolation {
  step: string | number;
  toolName: string;
  entryId: string;
  origin: string;
  frameUrl: string | null;
  permissionName: string;
  featureId: string;
  reportType: string;
  disposition: string;
  sourceFile: string | null;
  lineNumber: number | null;
  columnNumber: number | null;
  message: string;
  entryTs: string;
  reportTs: string;
  deltaMs: number;
}

export interface CorrelatedJournalEntry extends JournalEntry {
  violations: CorrelatedViolation[];
  policyEnforced: boolean;
}

export interface UnmatchedViolation {
  reportType: string;
  featureId: string;
  origin: string;
  url: string | null;
  disposition: string;
  message: string;
  sourceFile: string | null;
  lineNumber: number | null;
  columnNumber: number | null;
  reportTs: string;
}

export interface CorrelationResult {
  entries: CorrelatedJournalEntry[];
  correlations: CorrelatedViolation[];
  unmatchedViolations: UnmatchedViolation[];
  summary: {
    totalEntries: number;
    totalViolations: number;
    matchedCount: number;
    unmatchedCount: number;
  };
}

export interface PermissionStateInput {
  name: string;
  state: string;
  detail?: string;
}

export interface CapabilitySummary {
  name: string;
  browserState: string;
  journalAttempts: number;
  totalEntries: number;
  policyBlockedCount: number;
  violationCount: number;
  effectivePosture:
    | "allowed"
    | "prompt-required"
    | "browser-denied"
    | "policy-enforced"
    | "unsupported"
    | "unscanned";
}

export interface PolicyPostureSummary {
  totalProbes: number;
  countsByState: {
    granted: number;
    denied: number;
    prompt: number;
    unsupported: number;
    policyBlocked: number;
    unscanned: number;
  };
  capabilities: CapabilitySummary[];
  journalStats: {
    totalEntries: number;
    correlatedViolations: number;
    blockedSteps: number;
    silentPolicyBlocks: number;
    origins: string[];
    tools: string[];
  };
  postureLabel: "strict-sandbox" | "mixed-policy" | "permissive" | "unscanned";
}

export declare const PERMISSION_PROBES: readonly PermissionProbeDefinition[];
export declare const PERMISSION_PROBE_NAMES: readonly string[];

export function toIsoTimestamp(value?: number | string | Date | null): string;
export function toEpochMs(value?: number | string | Date | null): number;
export function normalizeOrigin(input?: string | null): string;
export function createJournalEntry(input?: JournalEntryInput): JournalEntry;
export function correlateViolationsToStep(
  entries?: Array<JournalEntry & Record<string, unknown>>,
  reportEvents?: Array<Record<string, unknown>>,
  options?: { windowMs?: number; skewBeforeMs?: number },
): CorrelationResult;
export function serializeJsonl(entries: Array<Record<string, unknown>>): string;
export function parseJsonl(text: string): JournalEntry[];
export function summarizePolicyPosture(
  permissionStates?:
    | PermissionStateInput[]
    | Record<string, string | { state?: string }>,
  journalEntries?: Array<JournalEntry & { violations?: CorrelatedViolation[]; policyEnforced?: boolean }>,
): PolicyPostureSummary;

export type PolicyRule = "deny" | "self" | "report-only";

export interface ReplayDiffItem {
  step: string | number;
  toolName: string;
  permissionName: string;
  originalState: string;
  replayState: string;
  reportOnlyViolation: boolean;
  reason: string;
}

export interface ReplayedJournalEntry extends JournalEntry {
  originalState?: string;
  replayState: string;
  replayReason: string;
  reportOnlyViolation?: boolean;
  changed: boolean;
}

export interface ReplayRunResult {
  policyMatrix: Record<string, PolicyRule>;
  headers: {
    enforced: string;
    reportOnly: string | null;
  };
  sandboxed: boolean;
  replayedEntries: ReplayedJournalEntry[];
  diffs: ReplayDiffItem[];
  summary: {
    totalEvaluated: number;
    changedCount: number;
    flippedToBlocked: number;
    flippedToAllowed: number;
    reportOnlyObserved: number;
  };
}

export declare const POLICY_REPLAY_CAPABILITIES: readonly string[];
export declare const DEFAULT_POLICY_MATRIX: Readonly<Record<string, PolicyRule>>;

export function buildPermissionsPolicyHeader(policyMatrix?: Record<string, string>): {
  enforced: string;
  reportOnly: string | null;
};

export function replayRun(
  recordedEntries?: Array<Record<string, unknown>>,
  policyMatrix?: Record<string, string>,
  options?: {
    hostPolicy?: Record<string, string>;
    iframeAllow?: Record<string, boolean>;
    sandboxed?: boolean;
    browserStates?: Record<string, string> | PermissionStateInput[];
  },
): ReplayRunResult;
