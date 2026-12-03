# Requirements Document — HexCrypt Astrolabe Observatory

## 1. Purpose & Domain Context
HexCrypt Astrolabe is a zero-backend cryptographic observatory for inspecting credential half-life decay, verifying webhook HMAC-SHA256 signatures with WebCrypto (`crypto.subtle`), and orchestrating zero-downtime dual-key rotations across four infrastructure tiers (`Root Signing`, `Webhook HMAC`, `mTLS Cert`, and `API Tokens`). Designed for the Kiroween 2026 **Costume Contest** category, its haunted horological astrolabe interface makes secret aging, blast radius, and rotation phase immediately legible without sacrificing engineering precision.

## 2. Functional Requirements

### FR-1: WebCrypto HMAC-SHA256 Signing & Constant-Time Verification
- **FR-1.1:** Sign arbitrary UTF-8 webhook payloads (including timestamped `t=<unix>,v1=<hex>` or raw `sha256=<hex>` envelopes) using real `globalThis.crypto.subtle` (`HMAC`, `SHA-256`).
- **FR-1.2:** Verify candidate signatures using constant-time hex comparison (`constantTimeHexEqual`) so invalid lengths, non-hex characters, or single-bit mutations fail safely without timing leaks.
- **FR-1.3:** Support dual-key verification (`verifyDualKeyWebhookSignature`) against both `activeSecret` and `stagedSecret` during active dual-key rotation windows, reporting which key slot matched (`primary`, `staged`, or `none`).

### FR-2: Key-Rotation Aging & Blast-Radius Engine
- **FR-2.1:** Compute deterministic lifecycle metrics for every vault credential given an evaluation timestamp `nowMs`: elapsed age, remaining TTL, cryptographic half-life countdown (`50%` TTL midpoint), burn percentage (`0..100%`), and angular orbital tension (`0..360°`).
- **FR-2.2:** Classify credential health states into `healthy`, `aging` (past half-life or `>= 55%` burn), `critical` (`>= 85%` burn or `< 7d` remaining), `expired` (`<= 0ms` remaining), and `compromised` (explicitly fractured/revoked).
- **FR-2.3:** Compute a weighted `blastRadiusScore` (`0..100`) driven by tier criticality, downstream service count, privilege scope, and aging/compromise multipliers.
- **FR-2.4:** Support time-horizon simulation (`+0d`, `+7d`, `+14d`, `+30d`, `+60d`) so operators can preview upcoming expiry fractures before production outages occur.

### FR-3: Zero-Downtime Dual-Key Rotation State Machine
- **FR-3.1:** Enforce strict rotation phase transitions: `IDLE -> STAGE_NEXT -> DUAL_VERIFY -> RETIRE_PREVIOUS -> IDLE`.
- **FR-3.2:** `STAGE_NEXT` generates a deterministic or WebCrypto-backed replacement key candidate in the `staged` slot without invalidating the `active` key.
- **FR-3.3:** `DUAL_VERIFY` enables concurrent acceptance of both `active` and `staged` keys and tracks consumer migration overlap progress.
- **FR-3.4:** `RETIRE_PREVIOUS` promotes the `staged` key to `active`, resets `issuedAt` and `expiresAt` for a fresh TTL window, increments key version (`vN -> vN+1`), clears any prior `compromised` seal fracture, and records an immutable audit trail entry.
- **FR-3.5:** Provide an emergency `markCompromised` transition (fracturing the orbital seal crimson and elevating blast-radius urgency) and `rollbackStaged` action to abort an unpromoted rotation safely.

### FR-4: Mechanical Astrolabe & Cryptex Dial Visualizer
- **FR-4.1:** Render four concentric horological brass orbital rings (`Root Signing`, `Webhook HMAC`, `mTLS Cert`, `API Tokens`) with degree graduations, cardinal azimuth ticks, and individual credential TTL burn arcs.
- **FR-4.2:** Visually distinguish healthy (`#34D399`), aging (`#C89B3C`), critical (`#E5A84B`), expired/compromised fractured seals (`#F87171` with broken ring glyph), and active dual-key rotations (split concentric inner/outer arc).
- **FR-4.3:** Clicking any orbital node selects the credential in the Inspector, Rotation Stepper, HMAC Observatory, and Credential Ledger simultaneously.

## 3. Non-Functional Requirements
- **NFR-1:** Zero runtime backend dependencies; 100% client-side execution with `crypto.subtle` in browser and Node 20+.
- **NFR-2:** Zero console errors, zero page errors, zero broken images, and zero horizontal overflow on desktop (`1280x720`) and mobile (`390x844`).
- **NFR-3:** Full TypeScript strict-mode compliance (`tsc --noEmit`) and `>= 42` passing Vitest tests (`0` failed, `0` skipped).
