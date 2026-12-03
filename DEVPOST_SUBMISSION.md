# Devpost Submission — HexCrypt Astrolabe

## Project Details
- **Title:** HexCrypt Astrolabe
- **Tagline:** Haunted horological brass astrolabe & WebCrypto HMAC-SHA256 dual-key rotation observatory.
- **Category:** Costume Contest (Kiroween 2026)
- **Live Demo URL:** https://cocvn157.github.io/hexcrypt-astrolabe-kiro/
- **GitHub Repository:** https://github.com/cocvn157/hexcrypt-astrolabe-kiro
- **Demo Video (MP4):** https://cdn.jsdelivr.net/gh/cocvn157/hexcrypt-astrolabe-kiro@media/hexcrypt-demo.mp4
- **License:** MIT

> **Submission Checklist Reminder:** Include your **Kiro User ID** in the Devpost submission form alongside the public repository, live GitHub Pages URL, and HD demo video link.

---

## Inspiration
Security and platform teams routinely manage hundreds of signing keys, webhook HMAC secrets, mTLS certificates, and short-lived API tokens—yet most tooling reduces cryptographic aging to sterile spreadsheet rows. For the **Kiroween 2026 Costume Contest**, we asked: *what if a haunted astronomical observatory and mechanical brass cryptex made every secret's half-life decay, blast radius, and rotation phase viscerally legible at a glance?*

## What It Does
**HexCrypt Astrolabe** pairs a museum-grade obsidian-and-brass horological interface with real client-side cryptography:
- **4-Ring Mechanical Astrolabe Dial:** Maps `Root Signing`, `Webhook HMAC`, `mTLS Cert`, and `API Tokens` to concentric orbital rings (`r = 92, 138, 184, 230`), rendering TTL burn arcs, fractured crimson seals on compromised/expired credentials, and split concentric dual-arcs during active rotations.
- **Real WebCrypto HMAC-SHA256 Observatory:** Uses native `crypto.subtle` and constant-time hex comparison (`constantTimeHexEqual`) to sign and verify `t=<unix>,v1=<hex>` and `sha256=<hex>` webhook payloads across both primary and staged keys.
- **Zero-Downtime Dual-Key Rotation Planner:** Guides operators through `STAGE_NEXT -> DUAL_VERIFY -> RETIRE_PREVIOUS` with rollback protection, automatic TTL reset, compromise seal healing, and exportable JSON audit logs.
- **Time-Horizon Scrubber:** Projects credential decay `+7d`, `+14d`, `+30d`, and `+60d` into the future to reveal upcoming fractures before outages occur.

## How We Built It & How Kiro Was Used
- **Specs (`.kiro/specs/hexcrypt-observatory/`):** Authored `requirements.md`, `design.md`, and `tasks.md` first to lock down WebCrypto constant-time invariants, orbital polar coordinates, and rotation FSM transitions.
- **Steering (`.kiro/steering/`):** Used `product.md` and `design-language.md` to enforce zero emojis, zero neon/purple AI-slop, tabular numerals (`@fontsource/ibm-plex-mono` + `@fontsource/ibm-plex-sans`), and meaningful visual telemetry on every SVG element.
- **Agent Hook (`.kiro/hooks/verify-hmac-observatory.kiro.hook`):** Configured automatic `tsc --noEmit && vitest run` validation whenever `shared/`, `web/`, or `tests/` files change.

## Verification & Quality
- **TypeScript:** `npx tsc --noEmit` — 0 errors
- **Vitest Suite:** `npx vitest run` — **47 / 47 tests passed** (0 failed, 0 skipped), validated against RFC 4231 HMAC-SHA256 vectors via `crypto.subtle`
- **Production Build:** `npm run build` — clean Vite bundle with zero external font or runtime CDN dependencies
- **Playwright Chrome QA:** Verified on `1280x720` desktop and `390x844` mobile viewports with `CONSOLE_ERR=0`, `PAGE_ERR=0`, `BROKEN_IMG=0`, and `MOBILE_OVERFLOW=False`
