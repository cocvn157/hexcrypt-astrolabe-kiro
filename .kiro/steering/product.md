# Product Steering — HexCrypt Astrolabe

## Identity
- **Product Name:** HexCrypt Astrolabe
- **Category:** Kiroween 2026 — Costume Contest
- **Mission:** Transform invisible secret aging, mTLS certificate expiry, and webhook HMAC key rotation into an unmistakable haunted horological observatory where every brass ring, degree tick, and fractured crimson seal communicates live cryptographic risk.

## Core Engineering Guarantees
1. **Real Cryptography Only:** All webhook HMAC-SHA256 signatures and verifications in the UI and test suite execute against `crypto.subtle` with constant-time hex comparison—never mocked hashes.
2. **Every Ornament Carries Telemetry:** Orbital ring radius encodes credential tier (`Root Signing`, `Webhook HMAC`, `mTLS Cert`, `API Tokens`); arc fill encodes TTL burn progress; fractured crimson glyphs mark expired or compromised seals; split dual-arcs represent active zero-downtime rotation windows.
3. **Zero-Downtime Discipline:** Rotations follow `STAGE_NEXT -> DUAL_VERIFY -> RETIRE_PREVIOUS` so webhook consumers and mTLS peers never experience hard cutover failures.
