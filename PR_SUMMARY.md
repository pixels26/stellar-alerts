# Implement Phase 7 freelancer escrow milestone tracker, Soroban SEP-0046 provenance, SEP-0030 recovery monitor and SEP-0008 regulated asset monitor

Closes #1153
Closes #1162
Closes #1169
Closes #1167

Upstream: `stellar-alerts-labs/stellar-alerts`

---

## 📌 Overview

This PR implements four high-complexity Stellar Wave issues for Phase 7. Each issue is delivered as a pure, unit-tested core module plus the API routes / worker / schema needed to run it in the API service.

| Issue | Area | Result |
| --- | --- | --- |
| #1153 | Freelancer / feature | `MilestoneEscrowTracker` state machine, tranche reconciliation, routes, Prisma models, alerts, unit tests |
| #1162 | Soroban / provenance | `ContractMetaExtractor` WASM `contractmetav0` scanner, `SCMetaEntry` XDR decoder, SDK risk flags, cached provenance API, unit tests |
| #1169 | Stellar / security | `Sep30RecoveryMonitor` quorum check, signer rotation/deprecation detection, recovery-signature alerts, worker, Prisma model, unit tests |
| #1167 | Stellar / compliance | `Sep8RegulatedAssetMonitor` TOML approval-server discovery, 3-op atomic pattern recognizer, approval-server probe, routes, unit tests |

---

## #1153 — Milestone-based escrowed contract payment tracker

### What changed

- **New `apps/api/src/modules/freelancer/milestone-tracker.service.ts`**
  - Pure state machine with explicit transitions: `DRAFT -> FUNDED -> PARTIALLY_RELEASED -> COMPLETED / DISPUTED`.
  - `deriveProgramStatus()` derives status from tranche states; a disputed tranche freezes the program in `DISPUTED`; all tranches released advances to `COMPLETED`.
  - `matchPendingTranche()` reconciles an on-chain release event by explicit tranche id, tranche position, or exact decimal amount match (stroop-exact).
  - `reconcileReleaseEvent()` is idempotent per transaction hash and refuses releases before funding or while disputed.
  - `MilestoneEscrowTracker` persists programs/tranches/events and alerts the freelancer through `deliverUserAlert` on escrow funding (`MILESTONE_ESCROW_FUNDED`), tranche release (`MILESTONE_TRANCHE_RELEASED`), program completion (`MILESTONE_PROGRAM_COMPLETED`) and dispute (`MILESTONE_DISPUTED`).
- **New `apps/api/src/modules/freelancer/milestone-tracker.routes.ts`** (registered in `apps/api/src/app.ts`)
  - `POST /api/v1/freelancer/milestone-programs` — create a schedule tied to a Soroban escrow contract or claimable balance.
  - `GET /api/v1/freelancer/milestone-programs/:id` — program + tranche status view.
  - `POST /api/v1/freelancer/milestone-programs/:id/fund` — mark escrow funded with the funding tx hash.
  - `POST /api/v1/freelancer/milestone-programs/:id/reconcile` — reconcile an escrow release tx (200 applied, 202 ignored with reason).
  - `POST /api/v1/freelancer/milestone-programs/:id/dispute` — mark a tranche/program disputed with reason.
- **`apps/api/prisma/schema.prisma`** — new `MilestoneEscrowProgram`, `MilestoneEscrowTranche` and `MilestoneEscrowEvent` models with unique release-event keys.

### Acceptance criteria

- [x] Tracks multi-tranche project schedules with `DRAFT -> FUNDED -> PARTIALLY_RELEASED -> COMPLETED / DISPUTED` progression
- [x] Automatically reconciles incoming release transactions against the matching pending tranche (idempotent per tx hash)
- [x] Alerts the freelancer when the client funds escrow, releases a tranche or disputes a milestone
- [x] Unit tests for state transitions, tranche matching and simulated escrow release events

---

## #1162 — SEP-0046 `contractmetav0` provenance extractor and SDK risk verifier

### What changed

- **New `apps/api/src/modules/soroban/contract-meta-extractor.ts`**
  - WASM custom-section scanner (`extractWasmCustomSections`) with bounds-checked LEB128 parsing.
  - Standalone `SCMetaEntry` XDR decoder (`decodeScMetaEntries`) for `SC_META_V0` key/value string pairs, with malformed/truncated/unsupported-discriminant errors.
  - `extractContractMeta()` returns decoded entries or `null` when `contractmetav0` is absent.
  - `buildProvenance()` extracts standard SEP-0046 keys (`rsver`, `rssdkver`, `source_repo`, `commit`, `home_domain`), validates repository URLs and home domains, builds a commit URL and flags unsafe values.
  - `assessSdkBuild()` flags deprecated SDK majors (< 22) and known vulnerable SDK releases.
  - `ContractMetaExtractor` caches by immutable SHA-256 WASM hash; optional Prisma-backed cache (`ContractMetaProvenance` model).
- **New `apps/api/src/modules/soroban/contract-meta.routes.ts`** (registered in `app.ts`)
  - `GET /api/v1/soroban/contracts/:contractId/provenance` — returns cached provenance keyed by WASM hash, validates contract id, returns 404 when wasm is unavailable.
- **`apps/api/prisma/schema.prisma`** — new `ContractMetaProvenance` model keyed by unique `wasmHash`.

### Acceptance criteria

- [x] Extracts all `SCMetaV0` key-value entries from the `contractmetav0` custom WASM section
- [x] Parses standard SEP-0046 keys and flags deprecated or vulnerable SDK builds
- [x] Exposes `GET /api/v1/soroban/contracts/:contractId/provenance` with results cached by immutable WASM hash
- [x] Unit tests cover the WASM section scanner and `SCMetaEntry` XDR decoder with synthetic WASM binaries

---

## #1169 — SEP-0030 multi-server account recovery signer rotation and availability monitor

### What changed

- **New `apps/api/src/modules/stellar/sep30-monitor.service.ts`**
  - `evaluateRecoveryQuorum()` checks on-chain signer weights against configured SEP-0030 server keys, skips deprecated keys and enforces both `requiredWeight` and the account threshold.
  - `detectSignerDrift()` compares registered keys against the latest keys reported by each recovery server and emits `SIGNER_ROTATED` or `SIGNER_DEPRECATED` findings.
  - `detectRecoverySignatureUse()` emits a `CRITICAL` `RECOVERY_SIGNER_USED` finding when any transaction signature belongs to a registered recovery signer (active or deprecated).
  - `Sep30RecoveryMonitor` runs per-wallet checks, isolates wallet failures, emits alerts via `deliverUserAlert`, and supports transaction signature checks.
- **New `apps/api/src/workers/sep30-monitor.worker.ts`** — 60 s poll loop using the shared `WorkerLifecycleManager` with supervisor heartbeat.
- **`apps/api/prisma/schema.prisma`** — new `Sep30RecoveryWatch` model storing wallet, required weight, account threshold and server signer set.

### Acceptance criteria

- [x] Tracks registered SEP-0030 recovery signer keys and validates on-chain signer weights satisfy recovery quorum thresholds
- [x] Detects recovery server signer rotation/deprecation and alerts wallet owners
- [x] Raises a high-priority security alert when an on-chain transaction carries a registered SEP-0030 recovery signature
- [x] Unit tests for quorum verification, key-drift detection and recovery-signature attribution

---

## #1167 — SEP-0008 regulated asset approval server tracker and compliance hold monitor

### What changed

- **New `apps/api/src/modules/stellar/sep8-monitor.service.ts`**
  - `extractSep8AssetsFromToml()` finds `regulated = true` currencies with a valid `approval_server` (or top-level `APPROVAL_SERVER`) in a parsed `stellar.toml`.
  - `discoverSep8Asset()` verifies the issuer's on-chain `home_domain` matches the domain that publishes the TOML and rejects unsafe/unsupported assets.
  - `isSafeApprovalServerUrl()` only accepts credential-free `https` URLs on safe public hostnames, preventing SSRF probes.
  - `detectSep8AtomicPattern()` recognizes the canonical 3-operation `set_trust_line_flags` (authorize) -> `payment` -> `set_trust_line_flags` (deauthorize) sequence and attributes the net transfer; supports bitmask and flag-name Horizon shapes.
  - `probeApprovalServer()` posts to the approval endpoint with a timeout; non-5xx is reachable, 2xx is compliant, 5xx/network errors are downtime.
  - `evaluateApprovalOutcome()` maps downtime, `action_required`, `pending` and `rejected` to operator alerts.
- **New `apps/api/src/modules/stellar/sep8-monitor.routes.ts`** (registered in `app.ts`)
  - `POST /api/v1/stellar/sep8/discover` — discover a verified regulated asset and its approval server.
  - `POST /api/v1/stellar/sep8/transactions/analyze` — recognize the atomic authorize-transfer-deauthorize pattern.
  - `POST /api/v1/stellar/sep8/approval-server/probe` — availability probe with alert classification.

### Acceptance criteria

- [x] Identifies SEP-0008 regulated assets via `regulated = true` and `approval_server` in verified `stellar.toml`
- [x] Detects canonical SEP-0008 3-operation atomic authorize-transfer-deauthorize patterns and attributes economic transfers
- [x] Probes approval server availability and alerts on compliance holds or approval endpoint downtime
- [x] Unit tests for the 3-operation pattern recognizer and TOML approval server extractor

---

## 🗂 Files changed

**New**
- `apps/api/src/modules/freelancer/milestone-tracker.service.ts`
- `apps/api/src/modules/freelancer/milestone-tracker.routes.ts`
- `apps/api/src/modules/freelancer/__tests__/milestone-tracker.service.test.ts`
- `apps/api/src/modules/soroban/contract-meta-extractor.ts`
- `apps/api/src/modules/soroban/contract-meta.routes.ts`
- `apps/api/src/modules/soroban/__tests__/contract-meta-extractor.test.ts`
- `apps/api/src/modules/stellar/sep30-monitor.service.ts`
- `apps/api/src/workers/sep30-monitor.worker.ts`
- `apps/api/src/modules/stellar/__tests__/sep30-monitor.service.test.ts`
- `apps/api/src/modules/stellar/sep8-monitor.service.ts`
- `apps/api/src/modules/stellar/sep8-monitor.routes.ts`
- `apps/api/src/modules/stellar/__tests__/sep8-monitor.service.test.ts`

**Updated**
- `apps/api/prisma/schema.prisma` — milestone escrow, contract meta provenance and SEP-30 recovery watch models
- `apps/api/src/app.ts` — route registration

---

## 🧪 Verification

```bash
npm ci
npx vitest run \
  apps/api/src/modules/freelancer/__tests__/milestone-tracker.service.test.ts \
  apps/api/src/modules/soroban/__tests__/contract-meta-extractor.test.ts \
  apps/api/src/modules/stellar/__tests__/sep30-monitor.service.test.ts \
  apps/api/src/modules/stellar/__tests__/sep8-monitor.service.test.ts
```

Tests are fully unit-level: Prisma, Horizon/Stellar RPC, alert delivery and HTTP fetchers are injected or mocked, so no database, Redis, Horizon or approval server is needed.

---

## ⚙️ Operational notes

- Run `npm run db:push --workspace=api` (or a Prisma migration) to create the new tables.
- Register SEP-30 watches in `Sep30RecoveryWatch` and run `apps/api/src/workers/sep30-monitor.worker.ts` under the supervisor to enable periodic checks.
- The SEP-8 route's `/discover` endpoint needs on-chain `home_domain` and TOML lookup dependencies wired in production; without them it fails closed with `503 SEP8_LOOKUP_NOT_CONFIGURED`.
- All new routes use the existing `authenticateHook` and are rate-limited where applicable.

---

## 🚫 Out of scope

- Regenerating the checked-in generated Prisma client; new models are accessed through the existing `(prisma as any)` pattern used by other recent modules.
- Persisting SEP-8 discovered asset/approval outcomes (issue lists only service and routes).
- End-to-end network tests against live Horizon, Soroban RPC, recovery servers or approval servers.
