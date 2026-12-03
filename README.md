# HexCrypt Astrolabe

**Kiroween 2026 — Costume Contest Entry**

> *Secret aging, TLS expiry velocity, and WebCrypto HMAC-SHA256 dual-key rotation rendered as a haunted horological brass astrolabe.*

- **Live Observatory:** https://cocvn157.github.io/hexcrypt-astrolabe-kiro/
- **HD Demo Video:** https://cdn.jsdelivr.net/gh/cocvn157/hexcrypt-astrolabe-kiro@media/hexcrypt-demo.mp4
- **Repository:** https://github.com/cocvn157/hexcrypt-astrolabe-kiro
- **License:** MIT (`2026 Luu Quoc Trung (@cocvn157)`)

---

## Overview

Most secret management dashboards bury credential decay inside flat tables until an expired mTLS certificate or stale webhook secret breaks production. **HexCrypt Astrolabe** reimagines secret lifecycle observability as a **horological cryptex conservatory** where every visual element carries live cryptographic telemetry:

1. **Mechanical Astrolabe & Cryptex Dial (`web/components/AstrolabeDial.tsx`)**
   - Four concentric orbital brass rings correspond to infrastructure trust tiers:
     - **Ring 1 (`r=92`):** Root Signing (`Ed25519-HSM`, `ECDSA P-384`)
     - **Ring 2 (`r=138`):** Webhook HMAC (`HMAC-SHA256`)
     - **Ring 3 (`r=184`):** mTLS Cert (`X.509`)
     - **Ring 4 (`r=230`):** API Tokens (`Opaque-256`)
   - **TTL Burn Arcs & Azimuth Alignment:** Arc sweep and semantic jewel color track remaining TTL (`#34D399` healthy, `#C89B3C` past half-life, `#E5A84B` critical `<7d` / `>=85%` burn).
   - **Fractured Crimson Seals:** Compromised or expired credentials fracture with crimson vector ticks (`#F87171`) and elevate blast-radius telemetry.
   - **Dual-Key Concentric Split Arcs:** Active zero-downtime rotations (`DUAL_VERIFY`, `RETIRE_PREVIOUS`) render concentric split brass + sage arcs around the orbital node.

2. **Real WebCrypto HMAC-SHA256 Observatory (`shared/vaultObservatory.ts`, `web/components/HmacObservatory.tsx`)**
   - Uses native `globalThis.crypto.subtle` (`HMAC`, `SHA-256`) — zero mocked hashes.
   - Implements **constant-time hexadecimal comparison** (`constantTimeHexEqual`) across full digest length without early exit.
   - Supports both Stripe-style (`t=<unix>,v1=<hex>`) and GitHub-style (`sha256=<hex>`) webhook envelopes across **Primary** and **Staged** keys simultaneously during dual-verify cutover windows.

3. **Zero-Downtime Dual-Key Rotation Planner (`web/components/RotationInspector.tsx`)**
   - Enforces a deterministic 3-step rotation state machine:
     `IDLE -> STAGE_NEXT -> DUAL_VERIFY -> RETIRE_PREVIOUS -> IDLE`
   - Generates cryptographic candidate secrets via `crypto.getRandomValues` + SHA-256 fingerprints, enables dual-key verification, drains primary traffic, promotes the staged key with a fresh TTL window, and records every transition in an exportable JSON audit chronicle.

4. **Time-Horizon Expiry Simulation**
   - Scrub between `Live`, `+7d`, `+14d`, `+30d`, and `+60d` to preview upcoming half-life transitions and seal fractures before production outages happen.

---

## `.kiro/` Engineering Harness

HexCrypt Astrolabe was built with structured Kiro specifications, design steering, and automated verification hooks:

- `.kiro/specs/hexcrypt-observatory/requirements.md` — Formal functional and non-functional requirements (FR-1 through FR-4, NFR-1 through NFR-3)
- `.kiro/specs/hexcrypt-observatory/design.md` — WebCrypto invariants, orbital polar geometry, and aesthetic system architecture
- `.kiro/specs/hexcrypt-observatory/tasks.md` — Tracked implementation milestones
- `.kiro/steering/product.md` — Domain identity and cryptographic guarantees
- `.kiro/steering/design-language.md` — Refined Haunted Conservatory palette & typography constraints
- `.kiro/hooks/verify-hmac-observatory.kiro.hook` — Automated `tsc --noEmit && vitest run` verification hook on source/test edits

---

## Local Development & Verification

```bash
npm install
npx tsc --noEmit
npx vitest run
npm run build
```

All `47` Vitest tests execute against real `crypto.subtle` (including RFC 4231 HMAC-SHA256 test vectors, constant-time comparison edge cases, orbital polar geometry, aging half-life boundaries, and full dual-key rotation cutover flows).
