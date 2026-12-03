# Design Document — HexCrypt Astrolabe

## 1. Architecture Overview
HexCrypt Astrolabe separates deterministic cryptographic state and aging math (`shared/vaultObservatory.ts`) from the React presentation layer (`web/`), allowing identical verification under Node Vitest tests and browser WebCrypto execution.

```
shared/vaultObservatory.ts
  ├── WebCrypto HMAC-SHA256 (signWebhookPayload, verifyWebhookSignature, verifyDualKeyWebhookSignature)
  ├── Constant-Time Hex Matcher (constantTimeHexEqual, normalizeHexSignature)
  ├── Aging & Blast-Radius Engine (evaluateCredentialAging, evaluateVaultSnapshot, computeBlastRadius)
  ├── Dual-Key Rotation FSM (stageNextKey, enterDualVerify, retirePreviousKey, rollbackRotation, flagCompromised)
  └── Astrolabe Polar Geometry (computeOrbitalGeometry, getTierRingRadius)

web/
  ├── App.tsx — Observatory shell, time-horizon scrubber, tier filter, summary counters, audit export
  ├── components/AstrolabeDial.tsx — Interactive 4-ring SVG horological cryptex dial & fractured seal renderer
  ├── components/RotationInspector.tsx — Selected seal telemetry, blast-radius breakdown, 3-step rotation stepper
  ├── components/HmacObservatory.tsx — Live WebCrypto HMAC-SHA256 signer & dual-key verifier workbench
  └── components/CredentialLedger.tsx — Tabular credential inventory synced with the astrolabe
```

## 2. Cryptographic & State Machine Invariants
1. **Constant-Time Verification:** `constantTimeHexEqual(a, b)` normalizes case, validates even-length hex digits, and XOR-accumulates every character code difference over the full length without short-circuiting.
2. **Dual-Key Overlap Safety:** During `STAGE_NEXT` and `DUAL_VERIFY`, `activeSecret` remains valid. Only `DUAL_VERIFY` permits verification telemetry to confirm zero-downtime cutover before `RETIRE_PREVIOUS` promotes `stagedSecret` -> `activeSecret`.
3. **Orbital Ring Mapping:**
   - Ring 1 (`root-signing`): radius `92`
   - Ring 2 (`webhook-hmac`): radius `138`
   - Ring 3 (`mtls-cert`): radius `184`
   - Ring 4 (`api-tokens`): radius `230`
   Each credential occupies a deterministic angular sector derived from its orbital index and displays an arc gauge proportional to TTL burn (`0°` to `330°` max sweep per node or full ring arc segment).

## 3. Aesthetic System (Haunted Horological Observatory)
- **Canvas:** `#090B0E` obsidian observatory slate
- **Panel Surface:** `#11141B` engraved plate with `1px` hairline `rgba(236, 231, 220, 0.08)`
- **Astrolabe Well:** `#181D26` recessed brass-rimmed dial housing
- **Primary Ink:** `#ECE7DC` parchment-ivory
- **Primary Accent:** `#C89B3C` aged horological brass
- **Semantic States:** `#34D399` healthy sage, `#E5A84B` aging/warning amber, `#F87171` fractured critical crimson
- **Typography:** Editorial serif display titles (`Palatino Linotype`, `Book Antiqua`, `Georgia`), `@fontsource/ibm-plex-sans` for UI, `@fontsource/ibm-plex-mono` with `tabular-nums` for cryptographic hex, timestamps, and countdowns.
