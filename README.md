# permission-replay-debugger

Standalone Cloudflare Workers + Web Platform debugger that audits browser permission posture (`navigator.permissions.query()`), executes capability probes inside an HTTP `Permissions-Policy` sandbox iframe (`/probe/restricted-policy`), correlates `ReportingObserver` violation records to tool step IDs and frame origins, and persists replayable JSONL traces in the Origin Private File System (`perm-journal.jsonl`).

## Routes

- `GET /` — Main debugger UI with baseline `Permissions-Policy` and `Content-Security-Policy` (`frame-ancestors 'self' https://aifoc.us https://*.aifoc.us http://localhost:* http://127.0.0.1:*; frame-src 'self';`).
- `GET /probe/restricted-policy` — Sandboxed iframe document served with `Permissions-Policy: camera=(), microphone=(), geolocation=(), usb=(), payment=()` and `Reporting-Endpoints: perm-endpoint="<origin>/api/report-noop"`. Registers a `ReportingObserver` (`permissions-policy-violation`, `feature-policy-violation`), serializes reports via `.toJSON()`, and relays payloads via `postMessage`.
- `POST /api/report-noop` — Accepts `application/reports+json` payloads and returns `204 No Content`.
- `GET /api/policy-meta` — Returns configured header metadata as JSON.

## Pure Journal Library

`public/lib/perm-journal.js` (+ `public/lib/perm-journal.d.ts`):
- `PERMISSION_PROBES`: `camera`, `microphone`, `geolocation`, `notifications`, `clipboard-read`, `persistent-storage`.
- `createJournalEntry({ step, toolName, origin, permissionName, state, source, detail, ts })`
- `correlateViolationsToStep(entries, reportEvents)`
- `serializeJsonl(entries)` / `parseJsonl(text)`
- `summarizePolicyPosture(permissionStates, journalEntries)`

## Development & Verification

```sh
npm install
npm run types
npm run check
npm run dev
```
