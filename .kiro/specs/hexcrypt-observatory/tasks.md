# Implementation Tasks — HexCrypt Astrolabe

- [x] **Task 1: Project Scaffolding & Config**
  - Configure Vite, React 19, Tailwind CSS v4, TypeScript strict mode, Vitest, and MIT `LICENSE`.
  - Add inline SVG astrolabe favicon and offline `@fontsource/ibm-plex-sans` + `@fontsource/ibm-plex-mono` typography.
- [x] **Task 2: Shared Cryptographic & Aging Engine (`shared/vaultObservatory.ts`)**
  - Implement WebCrypto (`crypto.subtle`) HMAC-SHA256 signing, constant-time hex comparison, and dual-key verification.
  - Implement credential aging, half-life countdowns, blast-radius scoring, and time-horizon simulation.
  - Implement zero-downtime dual-key rotation state machine (`IDLE -> STAGE_NEXT -> DUAL_VERIFY -> RETIRE_PREVIOUS`).
- [x] **Task 3: Mechanical Astrolabe & Observatory UI (`web/`)**
  - Build interactive 4-ring SVG Mechanical Astrolabe & Cryptex Dial (`AstrolabeDial.tsx`).
  - Build Seal Inspector & Dual-Key Rotation Stepper (`RotationInspector.tsx`).
  - Build WebCrypto HMAC-SHA256 Workbench (`HmacObservatory.tsx`).
  - Build Tabular Credential Ledger (`CredentialLedger.tsx`).
- [x] **Task 4: Verification Suite (`tests/vaultObservatory.test.ts`)**
  - Write `>= 42` Vitest tests covering WebCrypto HMAC-SHA256, constant-time edge cases, half-life aging math, blast-radius scoring, orbital geometry, and rotation FSM invariants.
- [x] **Task 5: Visual QA, Demo Capture & Publication**
  - Verify `tsc --noEmit`, `vitest run`, `vite build`, Playwright Chrome QA (`0` console/page errors, mobile responsiveness), and `1280x720` H.264 `.mp4` demo capture.
