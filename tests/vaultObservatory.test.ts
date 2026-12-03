import { describe, expect, it } from 'vitest';
import {
  MS_PER_DAY,
  MS_PER_HOUR,
  TIER_ORDER,
  beginRetirePrevious,
  bytesToHex,
  computeBlastRadius,
  computeHmacSha256Hex,
  computeKeyFingerprint,
  computeOrbitalGeometry,
  constantTimeHexEqual,
  createDefaultVault,
  enterDualVerify,
  evaluateCredentialAging,
  evaluateVaultSnapshot,
  flagCredentialCompromised,
  formatDurationCountdown,
  generateCryptographicSecret,
  getTierRingRadius,
  isValidHexString,
  parseWebhookSignatureHeader,
  retirePreviousKey,
  rollbackRotation,
  signWebhookPayload,
  stageNextKey,
  verifyDualKeyWebhookSignature,
  verifyWebhookSignature,
  type VaultCredential,
} from '@shared/vaultObservatory';

const BASE_NOW = Date.UTC(2026, 11, 3, 4, 0, 0);

function makeCredential(overrides: Partial<VaultCredential> = {}): VaultCredential {
  return {
    id: 'cred-test',
    name: 'Test Webhook HMAC',
    tier: 'webhook-hmac',
    algorithm: 'HMAC-SHA256',
    environment: 'production',
    privilegeScope: 'sign',
    ownerTeam: 'Security',
    version: 1,
    issuedAtMs: BASE_NOW - 10 * MS_PER_DAY,
    expiresAtMs: BASE_NOW + 80 * MS_PER_DAY,
    ttlDays: 90,
    activeSecret: 'hmac_demo_test_primary_secret_001',
    activeFingerprint: 'sha256:0011223344556677',
    stagedSecret: null,
    stagedFingerprint: null,
    rotationPhase: 'IDLE',
    rotationStartedAtMs: null,
    dualVerifyTrafficPct: 0,
    compromised: false,
    compromiseReason: null,
    downstreamServices: ['svc-a', 'svc-b'],
    orbitalAzimuthDeg: 90,
    ...overrides,
  };
}

describe('WebCrypto HMAC-SHA256 & Constant-Time Comparison', () => {
  it('matches RFC 4231 Test Case 2 vector via crypto.subtle', async () => {
    const digest = await computeHmacSha256Hex('Jefe', 'what do ya want for nothing?');
    expect(digest).toBe(
      '5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843'
    );
  });

  it('matches RFC 4231 Test Case 1 (20-byte 0x0b key) via crypto.subtle', async () => {
    const key = '\x0b'.repeat(20);
    const digest = await computeHmacSha256Hex(key, 'Hi There');
    expect(digest).toBe(
      'b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7'
    );
  });

  it('produces 64 lowercase hex characters for arbitrary UTF-8 payloads', async () => {
    const digest = await computeHmacSha256Hex('secret-key', '{"hello":"observatory"}');
    expect(digest).toMatch(/^[0-9a-f]{64}$/);
  });

  it('computes deterministic SHA-256 key fingerprints', async () => {
    const fp1 = await computeKeyFingerprint('hmac_demo_alpha');
    const fp2 = await computeKeyFingerprint('hmac_demo_alpha');
    const fp3 = await computeKeyFingerprint('hmac_demo_beta');
    expect(fp1).toBe(fp2);
    expect(fp1).not.toBe(fp3);
    expect(fp1).toMatch(/^sha256:[0-9a-f]{16}$/);
  });

  it('generates unique high-entropy secrets with custom prefix', () => {
    const s1 = generateCryptographicSecret('hmac_demo_', 16);
    const s2 = generateCryptographicSecret('hmac_demo_', 16);
    expect(s1.startsWith('hmac_demo_')).toBe(true);
    expect(s1.length).toBe('hmac_demo_'.length + 32);
    expect(s1).not.toBe(s2);
  });

  it('validates even-length hex strings properly', () => {
    expect(isValidHexString('deadbeef')).toBe(true);
    expect(isValidHexString('DEADBEEF')).toBe(true);
    expect(isValidHexString('abc')).toBe(false);
    expect(isValidHexString('zzzz')).toBe(false);
    expect(isValidHexString('')).toBe(false);
  });

  it('constantTimeHexEqual accepts identical digests regardless of case', () => {
    const hex = '5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843';
    expect(constantTimeHexEqual(hex, hex.toUpperCase())).toBe(true);
  });

  it('constantTimeHexEqual rejects single-character mutation', () => {
    const hex = '5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843';
    const mutated = '5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3842';
    expect(constantTimeHexEqual(hex, mutated)).toBe(false);
  });

  it('constantTimeHexEqual rejects mismatched lengths and non-hex strings', () => {
    expect(constantTimeHexEqual('aabb', 'aabbcc')).toBe(false);
    expect(constantTimeHexEqual('zzzz', 'zzzz')).toBe(false);
    expect(constantTimeHexEqual('', '')).toBe(false);
  });

  it('bytesToHex converts byte arrays accurately', () => {
    expect(bytesToHex(new Uint8Array([0, 15, 16, 255]))).toBe('000f10ff');
  });
});

describe('Webhook Signing & Dual-Key Verification', () => {
  it('signs and verifies stripe-v1 t=<ts>,v1=<hex> envelopes', async () => {
    const secret = 'hmac_demo_stripe_123';
    const payload = '{"id":"evt_1"}';
    const env = await signWebhookPayload(secret, payload, 1764734400, 'stripe-v1');
    expect(env.headerValue.startsWith('t=1764734400,v1=')).toBe(true);

    const res = await verifyWebhookSignature(secret, payload, env.headerValue);
    expect(res.valid).toBe(true);
    expect(res.format).toBe('stripe-v1');
  });

  it('signs and verifies github-sha256 sha256=<hex> envelopes', async () => {
    const secret = 'hmac_demo_gh_456';
    const payload = '{"action":"opened"}';
    const env = await signWebhookPayload(secret, payload, 1764734400, 'github-sha256');
    expect(env.headerValue.startsWith('sha256=')).toBe(true);

    const res = await verifyWebhookSignature(secret, payload, env.headerValue);
    expect(res.valid).toBe(true);
    expect(res.format).toBe('github-sha256');
  });

  it('verifies raw 64-character hex signatures without prefix', async () => {
    const secret = 'hmac_demo_raw';
    const payload = 'ping';
    const hex = await computeHmacSha256Hex(secret, payload);
    const res = await verifyWebhookSignature(secret, payload, hex);
    expect(res.valid).toBe(true);
    expect(res.format).toBe('raw-hex');
  });

  it('rejects tampered webhook payloads', async () => {
    const secret = 'hmac_demo_tamper';
    const env = await signWebhookPayload(secret, '{"amount":100}', 1764734400, 'stripe-v1');
    const res = await verifyWebhookSignature(secret, '{"amount":999}', env.headerValue);
    expect(res.valid).toBe(false);
  });

  it('rejects signatures from a wrong secret', async () => {
    const env = await signWebhookPayload('hmac_demo_a', '{"ok":true}', 1764734400, 'github-sha256');
    const res = await verifyWebhookSignature('hmac_demo_b', '{"ok":true}', env.headerValue);
    expect(res.valid).toBe(false);
  });

  it('rejects stripe-v1 headers missing timestamp', async () => {
    const res = await verifyWebhookSignature('hmac_demo_a', '{}', 'v1=deadbeef');
    expect(res.valid).toBe(false);
  });

  it('rejects empty signature headers cleanly', async () => {
    const res = await verifyWebhookSignature('hmac_demo_a', '{}', '   ');
    expect(res.valid).toBe(false);
  });

  it('parses multi-signature stripe-v1 headers', () => {
    const parsed = parseWebhookSignatureHeader('t=1700000000,v1=aaaa,v1=bbbb');
    expect(parsed.format).toBe('stripe-v1');
    expect(parsed.timestampSec).toBe(1700000000);
    expect(parsed.signatures).toEqual(['aaaa', 'bbbb']);
  });

  it('dual-key verification accepts staged key only when dualKeyWindowOpen is true', async () => {
    const primary = 'hmac_demo_old';
    const staged = 'hmac_demo_new';
    const payload = '{"event":"rotate"}';
    const stagedEnv = await signWebhookPayload(staged, payload, 1764734400, 'stripe-v1');

    const closedRes = await verifyDualKeyWebhookSignature(
      primary,
      staged,
      payload,
      stagedEnv.headerValue,
      false
    );
    expect(closedRes.valid).toBe(false);
    expect(closedRes.matchedSlot).toBe('none');

    const openRes = await verifyDualKeyWebhookSignature(
      primary,
      staged,
      payload,
      stagedEnv.headerValue,
      true
    );
    expect(openRes.valid).toBe(true);
    expect(openRes.matchedSlot).toBe('staged');
  });

  it('dual-key verification reports primary when primary signature matches', async () => {
    const primary = 'hmac_demo_old';
    const staged = 'hmac_demo_new';
    const payload = '{"event":"charge"}';
    const primaryEnv = await signWebhookPayload(primary, payload, 1764734400, 'stripe-v1');

    const res = await verifyDualKeyWebhookSignature(
      primary,
      staged,
      payload,
      primaryEnv.headerValue,
      true
    );
    expect(res.valid).toBe(true);
    expect(res.matchedSlot).toBe('primary');
  });
});

describe('Key-Rotation Aging & Blast-Radius Engine', () => {
  it('classifies young credentials as healthy before half-life', () => {
    const cred = makeCredential({
      issuedAtMs: BASE_NOW - 10 * MS_PER_DAY,
      expiresAtMs: BASE_NOW + 80 * MS_PER_DAY,
    });
    const tel = evaluateCredentialAging(cred, BASE_NOW);
    expect(tel.health).toBe('healthy');
    expect(tel.pastHalfLife).toBe(false);
    expect(tel.burnPercent).toBeCloseTo(11.1, 1);
  });

  it('classifies credentials past 50% TTL as aging', () => {
    const cred = makeCredential({
      issuedAtMs: BASE_NOW - 50 * MS_PER_DAY,
      expiresAtMs: BASE_NOW + 40 * MS_PER_DAY,
    });
    const tel = evaluateCredentialAging(cred, BASE_NOW);
    expect(tel.pastHalfLife).toBe(true);
    expect(tel.health).toBe('aging');
  });

  it('classifies credentials with <7d remaining as critical', () => {
    const cred = makeCredential({
      issuedAtMs: BASE_NOW - 85 * MS_PER_DAY,
      expiresAtMs: BASE_NOW + 5 * MS_PER_DAY,
    });
    const tel = evaluateCredentialAging(cred, BASE_NOW);
    expect(tel.health).toBe('critical');
  });

  it('classifies credentials past expiresAtMs as expired with 100% burn', () => {
    const cred = makeCredential({
      issuedAtMs: BASE_NOW - 95 * MS_PER_DAY,
      expiresAtMs: BASE_NOW - 5 * MS_PER_DAY,
    });
    const tel = evaluateCredentialAging(cred, BASE_NOW);
    expect(tel.health).toBe('expired');
    expect(tel.burnPercent).toBe(100);
    expect(tel.arcTensionDeg).toBe(360);
    expect(tel.countdownLabel).toContain('Expired');
  });

  it('compromised flag overrides otherwise healthy TTL', () => {
    const cred = makeCredential({ compromised: true });
    const tel = evaluateCredentialAging(cred, BASE_NOW);
    expect(tel.health).toBe('compromised');
  });

  it('computes blast radius weighted by tier, privilege, environment, and health', () => {
    const low = makeCredential({
      tier: 'api-tokens',
      environment: 'staging',
      privilegeScope: 'read',
      downstreamServices: [],
    });
    const high = makeCredential({
      tier: 'root-signing',
      environment: 'production',
      privilegeScope: 'admin',
      downstreamServices: ['a', 'b', 'c', 'd', 'e'],
    });
    const lowScore = computeBlastRadius(low, 'healthy');
    const highScore = computeBlastRadius(high, 'compromised');
    expect(lowScore).toBeLessThan(highScore);
    expect(highScore).toBeLessThanOrEqual(100);
    expect(lowScore).toBeGreaterThanOrEqual(0);
  });

  it('formats day, hour, minute, and expired countdowns deterministically', () => {
    expect(formatDurationCountdown(3 * MS_PER_DAY + 5 * MS_PER_HOUR)).toBe('3d 05h');
    expect(formatDurationCountdown(4 * MS_PER_HOUR + 9 * 60_000)).toBe('4h 09m');
    expect(formatDurationCountdown(27 * 60_000)).toBe('27m');
    expect(formatDurationCountdown(-2 * MS_PER_DAY)).toBe('Expired 2d 00h ago');
  });

  it('evaluates default vault snapshot and increases expired count over +60d horizon', () => {
    const { credentials } = createDefaultVault(BASE_NOW);
    const nowSnap = evaluateVaultSnapshot(credentials, BASE_NOW);
    const futureSnap = evaluateVaultSnapshot(credentials, BASE_NOW + 60 * MS_PER_DAY);

    expect(nowSnap.summary.totalCount).toBe(8);
    expect(nowSnap.summary.compromisedCount).toBe(1);
    expect(nowSnap.summary.activeRotationsCount).toBe(1);
    expect(futureSnap.summary.expiredCount).toBeGreaterThan(nowSnap.summary.expiredCount);
  });
});

describe('Mechanical Astrolabe Orbital Geometry', () => {
  it('assigns strictly increasing ring radii across the 4 credential tiers', () => {
    const radii = TIER_ORDER.map((tier) => getTierRingRadius(tier));
    expect(radii).toEqual([92, 138, 184, 230]);
    for (let i = 1; i < radii.length; i++) {
      expect(radii[i]).toBeGreaterThan(radii[i - 1]);
    }
  });

  it('places cardinal azimuth degrees on exact polar axes', () => {
    const creds = [
      makeCredential({ id: 'n', tier: 'root-signing', orbitalAzimuthDeg: 0 }),
      makeCredential({ id: 'e', tier: 'root-signing', orbitalAzimuthDeg: 90 }),
      makeCredential({ id: 's', tier: 'root-signing', orbitalAzimuthDeg: 180 }),
      makeCredential({ id: 'w', tier: 'root-signing', orbitalAzimuthDeg: 270 }),
    ];
    const nodes = computeOrbitalGeometry(creds, BASE_NOW, 280);
    expect(nodes[0].x).toBe(280);
    expect(nodes[0].y).toBe(280 - 92);
    expect(nodes[1].x).toBe(280 + 92);
    expect(nodes[1].y).toBe(280);
    expect(nodes[2].x).toBe(280);
    expect(nodes[2].y).toBe(280 + 92);
    expect(nodes[3].x).toBe(280 - 92);
    expect(nodes[3].y).toBe(280);
  });

  it('marks compromised or expired orbital nodes as fractured and dual-verify nodes as dualKeyActive', () => {
    const { credentials } = createDefaultVault(BASE_NOW);
    const nodes = computeOrbitalGeometry(credentials, BASE_NOW);
    const billing = nodes.find((n) => n.credentialId === 'cred-hmac-billing');
    const edge = nodes.find((n) => n.credentialId === 'cred-mtls-edge');
    const runner = nodes.find((n) => n.credentialId === 'cred-token-runner');

    expect(billing?.dualKeyActive).toBe(true);
    expect(billing?.fractured).toBe(false);
    expect(edge?.fractured).toBe(true);
    expect(runner?.fractured).toBe(true);
  });
});

describe('Zero-Downtime Dual-Key Rotation State Machine', () => {
  it('completes full STAGE_NEXT -> DUAL_VERIFY -> RETIRE_PREVIOUS -> IDLE lifecycle', () => {
    const initial = makeCredential({ compromised: true, compromiseReason: 'leaked' });

    const s1 = stageNextKey(initial, BASE_NOW + 1000, 'hmac_demo_next_002', 'sha256:next002');
    expect(s1.credential.rotationPhase).toBe('STAGE_NEXT');
    expect(s1.credential.stagedSecret).toBe('hmac_demo_next_002');
    expect(s1.credential.activeSecret).toBe(initial.activeSecret);
    expect(s1.auditEntry.toPhase).toBe('STAGE_NEXT');

    const s2 = enterDualVerify(s1.credential, BASE_NOW + 2000, 50);
    expect(s2.credential.rotationPhase).toBe('DUAL_VERIFY');
    expect(s2.credential.dualVerifyTrafficPct).toBe(50);

    const s3 = beginRetirePrevious(s2.credential, BASE_NOW + 3000);
    expect(s3.credential.rotationPhase).toBe('RETIRE_PREVIOUS');
    expect(s3.credential.dualVerifyTrafficPct).toBe(100);

    const s4 = retirePreviousKey(s3.credential, BASE_NOW + 4000);
    expect(s4.credential.rotationPhase).toBe('IDLE');
    expect(s4.credential.version).toBe(2);
    expect(s4.credential.activeSecret).toBe('hmac_demo_next_002');
    expect(s4.credential.stagedSecret).toBeNull();
    expect(s4.credential.compromised).toBe(false);
    expect(s4.credential.compromiseReason).toBeNull();
    expect(s4.credential.issuedAtMs).toBe(BASE_NOW + 4000);
    expect(s4.credential.expiresAtMs).toBe(BASE_NOW + 4000 + initial.ttlDays * MS_PER_DAY);
  });

  it('supports direct retirement from DUAL_VERIFY', () => {
    const cred = makeCredential({
      rotationPhase: 'DUAL_VERIFY',
      stagedSecret: 'hmac_demo_promoted',
      stagedFingerprint: 'sha256:promoted',
    });
    const res = retirePreviousKey(cred, BASE_NOW);
    expect(res.credential.rotationPhase).toBe('IDLE');
    expect(res.credential.activeSecret).toBe('hmac_demo_promoted');
  });

  it('rollbackRotation aborts staged rotation without changing active secret or version', () => {
    const initial = makeCredential({ version: 4, activeSecret: 'hmac_demo_keep' });
    const staged = stageNextKey(initial, BASE_NOW, 'hmac_demo_discard').credential;
    const dual = enterDualVerify(staged, BASE_NOW + 1000).credential;
    const rolled = rollbackRotation(dual, BASE_NOW + 2000);

    expect(rolled.credential.rotationPhase).toBe('IDLE');
    expect(rolled.credential.activeSecret).toBe('hmac_demo_keep');
    expect(rolled.credential.stagedSecret).toBeNull();
    expect(rolled.credential.version).toBe(4);
  });

  it('throws on invalid rotation state machine transitions', () => {
    const idle = makeCredential({ rotationPhase: 'IDLE' });
    expect(() => enterDualVerify(idle, BASE_NOW)).toThrow();
    expect(() => beginRetirePrevious(idle, BASE_NOW)).toThrow();
    expect(() => retirePreviousKey(idle, BASE_NOW)).toThrow();
    expect(() => rollbackRotation(idle, BASE_NOW)).toThrow();

    const staged = stageNextKey(idle, BASE_NOW).credential;
    expect(() => stageNextKey(staged, BASE_NOW)).toThrow();
    expect(() => beginRetirePrevious(staged, BASE_NOW)).toThrow();
    expect(() => retirePreviousKey(staged, BASE_NOW)).toThrow();
  });

  it('flagCredentialCompromised fractures seal and preserves audit history', () => {
    const cred = makeCredential();
    const res = flagCredentialCompromised(cred, BASE_NOW, 'Replay detected');
    expect(res.credential.compromised).toBe(true);
    expect(res.credential.compromiseReason).toBe('Replay detected');
    expect(res.auditEntry.note).toContain('Replay detected');
  });

  it('verifies real WebCrypto signatures seamlessly across a live rotation cutover', async () => {
    const initial = makeCredential({ activeSecret: 'hmac_demo_v1_alpha' });
    const payload = '{"event":"rotation.cutover"}';
    const sigV1 = await signWebhookPayload('hmac_demo_v1_alpha', payload, 1764734400, 'stripe-v1');
    const sigV2 = await signWebhookPayload('hmac_demo_v2_beta', payload, 1764734400, 'stripe-v1');

    const staged = stageNextKey(initial, BASE_NOW, 'hmac_demo_v2_beta').credential;
    const dual = enterDualVerify(staged, BASE_NOW + 1000).credential;

    const v1DuringDual = await verifyDualKeyWebhookSignature(
      dual.activeSecret,
      dual.stagedSecret,
      payload,
      sigV1.headerValue,
      true
    );
    const v2DuringDual = await verifyDualKeyWebhookSignature(
      dual.activeSecret,
      dual.stagedSecret,
      payload,
      sigV2.headerValue,
      true
    );
    expect(v1DuringDual.matchedSlot).toBe('primary');
    expect(v2DuringDual.matchedSlot).toBe('staged');

    const retired = retirePreviousKey(dual, BASE_NOW + 2000).credential;
    const v1AfterRetire = await verifyDualKeyWebhookSignature(
      retired.activeSecret,
      retired.stagedSecret,
      payload,
      sigV1.headerValue,
      false
    );
    const v2AfterRetire = await verifyDualKeyWebhookSignature(
      retired.activeSecret,
      retired.stagedSecret,
      payload,
      sigV2.headerValue,
      false
    );
    expect(v1AfterRetire.valid).toBe(false);
    expect(v2AfterRetire.valid).toBe(true);
    expect(v2AfterRetire.matchedSlot).toBe('primary');
  });
});

describe('Boundary Conditions & Edge Cases', () => {
  it('clamps burnRatio to 0 when evaluation timestamp precedes issuedAtMs', () => {
    const cred = makeCredential({ issuedAtMs: BASE_NOW + 1000, expiresAtMs: BASE_NOW + 10 * MS_PER_DAY });
    const tel = evaluateCredentialAging(cred, BASE_NOW);
    expect(tel.burnRatio).toBe(0);
    expect(tel.burnPercent).toBe(0);
    expect(tel.health).toBe('healthy');
  });

  it('transitions to aging exactly at the 50% cryptographic half-life midpoint', () => {
    const cred = makeCredential({
      issuedAtMs: BASE_NOW - 45 * MS_PER_DAY,
      expiresAtMs: BASE_NOW + 45 * MS_PER_DAY,
    });
    const tel = evaluateCredentialAging(cred, BASE_NOW);
    expect(tel.pastHalfLife).toBe(true);
    expect(tel.burnPercent).toBe(50);
    expect(tel.health).toBe('aging');
  });

  it('transitions to critical at exactly 7 days remaining even if burnRatio < 0.85', () => {
    const cred = makeCredential({
      issuedAtMs: BASE_NOW - 7 * MS_PER_DAY,
      expiresAtMs: BASE_NOW + 7 * MS_PER_DAY,
    });
    const tel = evaluateCredentialAging(cred, BASE_NOW);
    expect(tel.burnPercent).toBe(50);
    expect(tel.health).toBe('critical');
  });

  it('transitions to critical at 85% TTL burn even when >7 days remain', () => {
    const cred = makeCredential({
      issuedAtMs: BASE_NOW - 85 * MS_PER_DAY,
      expiresAtMs: BASE_NOW + 15 * MS_PER_DAY,
    });
    const tel = evaluateCredentialAging(cred, BASE_NOW);
    expect(tel.burnPercent).toBe(85);
    expect(tel.health).toBe('critical');
  });

  it('adds +4 production blast-radius weight compared to staging', () => {
    const prod = makeCredential({ environment: 'production' });
    const staging = makeCredential({ environment: 'staging' });
    expect(computeBlastRadius(prod, 'healthy') - computeBlastRadius(staging, 'healthy')).toBe(4);
  });

  it('caps downstream service blast-radius contribution at 18 points', () => {
    const fiveSvc = makeCredential({ downstreamServices: ['1', '2', '3', '4', '5'] });
    const tenSvc = makeCredential({
      downstreamServices: ['1', '2', '3', '4', '5', '6', '7', '8', '9', '10'],
    });
    expect(computeBlastRadius(fiveSvc, 'healthy')).toBe(computeBlastRadius(tenSvc, 'healthy'));
  });

  it('wraps negative and >360 azimuth degrees into [0, 360) in orbital geometry', () => {
    const creds = [
      makeCredential({ id: 'neg', orbitalAzimuthDeg: -90 }),
      makeCredential({ id: 'over', orbitalAzimuthDeg: 450 }),
    ];
    const nodes = computeOrbitalGeometry(creds, BASE_NOW, 280);
    expect(nodes[0].angleDeg).toBe(270);
    expect(nodes[1].angleDeg).toBe(90);
  });

  it('signs and verifies empty and Unicode UTF-8 webhook payloads', async () => {
    const secret = 'hmac_demo_utf8';
    for (const payload of ['', '{"city":"TP. Hồ Chí Minh","seal":"Δ"}']) {
      const env = await signWebhookPayload(secret, payload, 1764734400, 'github-sha256');
      const res = await verifyWebhookSignature(secret, payload, env.headerValue);
      expect(res.valid).toBe(true);
    }
  });

  it('verifies multi-signature stripe-v1 headers when the second v1 digest matches', async () => {
    const secret = 'hmac_demo_multi';
    const payload = '{"multi":true}';
    const env = await signWebhookPayload(secret, payload, 1764734400, 'stripe-v1');
    const validHex = env.hexDigest;
    const header = `t=1764734400,v1=${'0'.repeat(64)},v1=${validHex}`;
    const res = await verifyWebhookSignature(secret, payload, header);
    expect(res.valid).toBe(true);
  });

  it('default vault covers all four credential tiers with initial audit log entries', () => {
    const { credentials, auditLog } = createDefaultVault(BASE_NOW);
    const tiers = new Set(credentials.map((c) => c.tier));
    expect(tiers.size).toBe(4);
    expect(auditLog.length).toBeGreaterThanOrEqual(2);
  });
});
