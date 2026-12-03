/**
 * HexCrypt Astrolabe — Cryptographic Observatory, Aging Engine & Dual-Key Rotation FSM.
 * Runs identically in modern browsers and Node 20+ via WebCrypto (`globalThis.crypto.subtle`).
 */

export const MS_PER_HOUR = 3_600_000;
export const MS_PER_DAY = 86_400_000;

export type CredentialTier =
  | 'root-signing'
  | 'webhook-hmac'
  | 'mtls-cert'
  | 'api-tokens';

export type CredentialHealth =
  | 'healthy'
  | 'aging'
  | 'critical'
  | 'expired'
  | 'compromised';

export type RotationPhase =
  | 'IDLE'
  | 'STAGE_NEXT'
  | 'DUAL_VERIFY'
  | 'RETIRE_PREVIOUS';

export type PrivilegeScope = 'admin' | 'sign' | 'write' | 'read';

export type SignatureEnvelopeFormat = 'stripe-v1' | 'github-sha256';

export interface TierConfig {
  tier: CredentialTier;
  label: string;
  shortLabel: string;
  ringIndex: number;
  ringRadius: number;
  baseBlastWeight: number;
  defaultTtlDays: number;
}

export const TIER_CONFIGS: Record<CredentialTier, TierConfig> = {
  'root-signing': {
    tier: 'root-signing',
    label: 'Root Signing',
    shortLabel: 'Root',
    ringIndex: 0,
    ringRadius: 92,
    baseBlastWeight: 40,
    defaultTtlDays: 180,
  },
  'webhook-hmac': {
    tier: 'webhook-hmac',
    label: 'Webhook HMAC',
    shortLabel: 'HMAC',
    ringIndex: 1,
    ringRadius: 138,
    baseBlastWeight: 28,
    defaultTtlDays: 90,
  },
  'mtls-cert': {
    tier: 'mtls-cert',
    label: 'mTLS Cert',
    shortLabel: 'mTLS',
    ringIndex: 2,
    ringRadius: 184,
    baseBlastWeight: 34,
    defaultTtlDays: 60,
  },
  'api-tokens': {
    tier: 'api-tokens',
    label: 'API Tokens',
    shortLabel: 'Token',
    ringIndex: 3,
    ringRadius: 230,
    baseBlastWeight: 20,
    defaultTtlDays: 30,
  },
};

export const TIER_ORDER: CredentialTier[] = [
  'root-signing',
  'webhook-hmac',
  'mtls-cert',
  'api-tokens',
];

export interface RotationAuditEntry {
  id: string;
  timestampMs: number;
  credentialId: string;
  fromPhase: RotationPhase;
  toPhase: RotationPhase;
  note: string;
}

export interface VaultCredential {
  id: string;
  name: string;
  tier: CredentialTier;
  algorithm: string;
  environment: 'production' | 'staging';
  privilegeScope: PrivilegeScope;
  ownerTeam: string;
  version: number;
  issuedAtMs: number;
  expiresAtMs: number;
  ttlDays: number;
  activeSecret: string;
  activeFingerprint: string;
  stagedSecret: string | null;
  stagedFingerprint: string | null;
  rotationPhase: RotationPhase;
  rotationStartedAtMs: number | null;
  dualVerifyTrafficPct: number;
  compromised: boolean;
  compromiseReason: string | null;
  downstreamServices: string[];
  orbitalAzimuthDeg: number;
}

export interface CredentialTelemetry {
  credentialId: string;
  tier: CredentialTier;
  health: CredentialHealth;
  elapsedMs: number;
  remainingMs: number;
  totalTtlMs: number;
  halfLifeAtMs: number;
  halfLifeRemainingMs: number;
  pastHalfLife: boolean;
  burnRatio: number;
  burnPercent: number;
  arcTensionDeg: number;
  blastRadiusScore: number;
  dualKeyActive: boolean;
  countdownLabel: string;
  halfLifeLabel: string;
}

export interface VaultSummaryMetrics {
  totalCount: number;
  healthyCount: number;
  agingCount: number;
  criticalCount: number;
  expiredCount: number;
  compromisedCount: number;
  activeRotationsCount: number;
  maxBlastRadius: number;
  meanBurnPercent: number;
}

export interface OrbitalNodeGeometry {
  credentialId: string;
  tier: CredentialTier;
  ringIndex: number;
  ringRadius: number;
  angleDeg: number;
  angleRad: number;
  x: number;
  y: number;
  health: CredentialHealth;
  rotationPhase: RotationPhase;
  burnRatio: number;
  arcStartDeg: number;
  arcEndDeg: number;
  dualKeyActive: boolean;
  fractured: boolean;
}

export interface SignedWebhookEnvelope {
  format: SignatureEnvelopeFormat;
  timestampSec: number;
  signedMessage: string;
  hexDigest: string;
  headerValue: string;
}

export interface ParsedSignatureHeader {
  format: SignatureEnvelopeFormat | 'raw-hex';
  timestampSec?: number;
  signatures: string[];
}

export interface WebhookVerificationResult {
  valid: boolean;
  format: SignatureEnvelopeFormat | 'raw-hex';
  expectedHex: string;
  providedHex: string;
  reason: string;
}

export interface DualKeyVerificationResult {
  valid: boolean;
  matchedSlot: 'primary' | 'staged' | 'none';
  primaryResult: WebhookVerificationResult;
  stagedResult: WebhookVerificationResult | null;
  dualKeyWindowOpen: boolean;
}

function getSubtleCrypto(): SubtleCrypto {
  const cryptoObj = globalThis.crypto;
  if (!cryptoObj || !cryptoObj.subtle) {
    throw new Error('WebCrypto SubtleCrypto is unavailable in this runtime.');
  }
  return cryptoObj.subtle;
}

const textEncoder = new TextEncoder();

export function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

export function isValidHexString(value: string): boolean {
  return value.length > 0 && value.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(value);
}

/**
 * Constant-time hexadecimal string comparison.
 * Evaluates across the full max length without early exit and validates hex syntax.
 */
export function constantTimeHexEqual(a: string, b: string): boolean {
  const normA = a.trim().toLowerCase();
  const normB = b.trim().toLowerCase();

  const validA = isValidHexString(normA);
  const validB = isValidHexString(normB);

  const maxLen = Math.max(normA.length, normB.length);
  let diff = normA.length ^ normB.length;
  if (!validA || !validB) {
    diff |= 1;
  }

  for (let i = 0; i < maxLen; i++) {
    const charA = i < normA.length ? normA.charCodeAt(i) : 0;
    const charB = i < normB.length ? normB.charCodeAt(i) : 0;
    diff |= charA ^ charB;
  }

  return diff === 0 && maxLen > 0;
}

/**
 * Computes a real SHA-256 HMAC digest using `crypto.subtle`.
 */
export async function computeHmacSha256Hex(secret: string, message: string): Promise<string> {
  const subtle = getSubtleCrypto();
  const keyData = textEncoder.encode(secret);
  const msgData = textEncoder.encode(message);

  const cryptoKey = await subtle.importKey(
    'raw',
    keyData,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );

  const signatureBuf = await subtle.sign('HMAC', cryptoKey, msgData);
  return bytesToHex(new Uint8Array(signatureBuf));
}

/**
 * Computes a deterministic truncated SHA-256 fingerprint for display & inspection.
 */
export async function computeKeyFingerprint(secret: string): Promise<string> {
  const subtle = getSubtleCrypto();
  const digest = await subtle.digest('SHA-256', textEncoder.encode(secret));
  const hex = bytesToHex(new Uint8Array(digest));
  return `sha256:${hex.slice(0, 16)}`;
}

/**
 * Generates high-entropy secret material using `crypto.getRandomValues`.
 */
export function generateCryptographicSecret(prefix = 'hx_live_', byteLength = 24): string {
  const buf = new Uint8Array(byteLength);
  if (globalThis.crypto && typeof globalThis.crypto.getRandomValues === 'function') {
    globalThis.crypto.getRandomValues(buf);
  } else {
    throw new Error('crypto.getRandomValues is unavailable in this runtime.');
  }
  return `${prefix}${bytesToHex(buf)}`;
}

/**
 * Signs a webhook payload into either `t=<ts>,v1=<hex>` or `sha256=<hex>` envelope.
 */
export async function signWebhookPayload(
  secret: string,
  payload: string,
  timestampSec = Math.floor(Date.now() / 1000),
  format: SignatureEnvelopeFormat = 'stripe-v1'
): Promise<SignedWebhookEnvelope> {
  const signedMessage = format === 'stripe-v1' ? `${timestampSec}.${payload}` : payload;
  const hexDigest = await computeHmacSha256Hex(secret, signedMessage);
  const headerValue =
    format === 'stripe-v1' ? `t=${timestampSec},v1=${hexDigest}` : `sha256=${hexDigest}`;

  return {
    format,
    timestampSec,
    signedMessage,
    hexDigest,
    headerValue,
  };
}

/**
 * Parses `t=<ts>,v1=<hex>` or `sha256=<hex>` or raw 64-char hex header strings.
 */
export function parseWebhookSignatureHeader(header: string): ParsedSignatureHeader {
  const trimmed = header.trim();
  if (trimmed.toLowerCase().startsWith('sha256=')) {
    const sig = trimmed.slice(7).trim();
    return {
      format: 'github-sha256',
      signatures: sig ? [sig] : [],
    };
  }

  if (trimmed.includes('v1=') && trimmed.includes('t=')) {
    const parts = trimmed.split(',').map((segment) => segment.trim());
    let timestampSec: number | undefined;
    const signatures: string[] = [];

    for (const part of parts) {
      if (part.startsWith('t=')) {
        const parsedTs = Number(part.slice(2));
        if (Number.isFinite(parsedTs)) {
          timestampSec = parsedTs;
        }
      } else if (part.startsWith('v1=')) {
        const sig = part.slice(3).trim();
        if (sig) signatures.push(sig);
      }
    }

    return {
      format: 'stripe-v1',
      timestampSec,
      signatures,
    };
  }

  return {
    format: 'raw-hex',
    signatures: trimmed ? [trimmed] : [],
  };
}

/**
 * Verifies a single secret against a webhook signature header using WebCrypto + constant-time hex compare.
 */
export async function verifyWebhookSignature(
  secret: string,
  payload: string,
  signatureHeader: string
): Promise<WebhookVerificationResult> {
  const parsed = parseWebhookSignatureHeader(signatureHeader);
  if (parsed.signatures.length === 0) {
    return {
      valid: false,
      format: parsed.format,
      expectedHex: '',
      providedHex: '',
      reason: 'Missing signature digest in header.',
    };
  }

  if (parsed.format === 'stripe-v1' && parsed.timestampSec === undefined) {
    return {
      valid: false,
      format: 'stripe-v1',
      expectedHex: '',
      providedHex: parsed.signatures[0] ?? '',
      reason: 'Missing or invalid t=<unix> timestamp in Stripe-style signature header.',
    };
  }

  const signedMessage =
    parsed.format === 'stripe-v1' ? `${parsed.timestampSec}.${payload}` : payload;

  const expectedHex = await computeHmacSha256Hex(secret, signedMessage);

  let matched = false;
  for (const candidate of parsed.signatures) {
    if (constantTimeHexEqual(expectedHex, candidate)) {
      matched = true;
    }
  }

  return {
    valid: matched,
    format: parsed.format,
    expectedHex,
    providedHex: parsed.signatures[0] ?? '',
    reason: matched
      ? 'HMAC-SHA256 signature verified in constant time.'
      : 'Digest mismatch against expected HMAC-SHA256.',
  };
}

/**
 * Verifies a webhook signature across active and (when dual-key is open) staged secrets.
 */
export async function verifyDualKeyWebhookSignature(
  activeSecret: string,
  stagedSecret: string | null,
  payload: string,
  signatureHeader: string,
  dualKeyWindowOpen: boolean
): Promise<DualKeyVerificationResult> {
  const primaryResult = await verifyWebhookSignature(activeSecret, payload, signatureHeader);
  const stagedResult =
    dualKeyWindowOpen && stagedSecret
      ? await verifyWebhookSignature(stagedSecret, payload, signatureHeader)
      : null;

  let matchedSlot: 'primary' | 'staged' | 'none' = 'none';
  if (primaryResult.valid) {
    matchedSlot = 'primary';
  } else if (stagedResult?.valid) {
    matchedSlot = 'staged';
  }

  return {
    valid: matchedSlot !== 'none',
    matchedSlot,
    primaryResult,
    stagedResult,
    dualKeyWindowOpen,
  };
}

function clamp(value: number, min: number, max: number): number {
  return Math.min(max, Math.max(min, value));
}

export function formatDurationCountdown(ms: number): string {
  const abs = Math.abs(ms);
  const totalMinutes = Math.floor(abs / 60_000);
  const days = Math.floor(totalMinutes / (60 * 24));
  const hours = Math.floor((totalMinutes % (60 * 24)) / 60);
  const minutes = totalMinutes % 60;

  let core: string;
  if (days >= 1) {
    core = `${days}d ${String(hours).padStart(2, '0')}h`;
  } else if (hours >= 1) {
    core = `${hours}h ${String(minutes).padStart(2, '0')}m`;
  } else {
    core = `${minutes}m`;
  }

  return ms < 0 ? `Expired ${core} ago` : core;
}

const PRIVILEGE_WEIGHT: Record<PrivilegeScope, number> = {
  admin: 24,
  sign: 18,
  write: 15,
  read: 8,
};

const HEALTH_URGENCY_WEIGHT: Record<CredentialHealth, number> = {
  healthy: 0,
  aging: 6,
  critical: 12,
  expired: 15,
  compromised: 18,
};

export function computeBlastRadius(
  credential: VaultCredential,
  health: CredentialHealth
): number {
  const tierWeight = TIER_CONFIGS[credential.tier].baseBlastWeight;
  const privilegeWeight = PRIVILEGE_WEIGHT[credential.privilegeScope];
  const serviceWeight = Math.min(18, credential.downstreamServices.length * 4);
  const urgencyWeight = HEALTH_URGENCY_WEIGHT[health];
  const envBonus = credential.environment === 'production' ? 4 : 0;

  return clamp(
    tierWeight + privilegeWeight + serviceWeight + urgencyWeight + envBonus,
    0,
    100
  );
}

/**
 * Evaluates cryptographic half-life, TTL burn progress, health state, and blast radius.
 */
export function evaluateCredentialAging(
  credential: VaultCredential,
  nowMs: number
): CredentialTelemetry {
  const totalTtlMs = Math.max(1, credential.expiresAtMs - credential.issuedAtMs);
  const elapsedMs = Math.max(0, nowMs - credential.issuedAtMs);
  const remainingMs = credential.expiresAtMs - nowMs;
  const halfLifeAtMs = credential.issuedAtMs + totalTtlMs * 0.5;
  const halfLifeRemainingMs = halfLifeAtMs - nowMs;
  const pastHalfLife = nowMs >= halfLifeAtMs;

  const burnRatio = clamp(elapsedMs / totalTtlMs, 0, 1);
  const burnPercent = Math.round(burnRatio * 1000) / 10;
  const arcTensionDeg = Math.round(burnRatio * 360 * 10) / 10;

  let health: CredentialHealth;
  if (credential.compromised) {
    health = 'compromised';
  } else if (remainingMs <= 0) {
    health = 'expired';
  } else if (burnRatio >= 0.85 || remainingMs <= 7 * MS_PER_DAY) {
    health = 'critical';
  } else if (pastHalfLife || burnRatio >= 0.55) {
    health = 'aging';
  } else {
    health = 'healthy';
  }

  const dualKeyActive =
    credential.rotationPhase === 'DUAL_VERIFY' ||
    credential.rotationPhase === 'RETIRE_PREVIOUS';

  return {
    credentialId: credential.id,
    tier: credential.tier,
    health,
    elapsedMs,
    remainingMs,
    totalTtlMs,
    halfLifeAtMs,
    halfLifeRemainingMs,
    pastHalfLife,
    burnRatio,
    burnPercent,
    arcTensionDeg,
    blastRadiusScore: computeBlastRadius(credential, health),
    dualKeyActive,
    countdownLabel: formatDurationCountdown(remainingMs),
    halfLifeLabel: pastHalfLife
      ? `Passed ${formatDurationCountdown(-Math.abs(halfLifeRemainingMs)).replace('Expired ', '')}`
      : `In ${formatDurationCountdown(halfLifeRemainingMs)}`,
  };
}

export function evaluateVaultSnapshot(
  credentials: VaultCredential[],
  nowMs: number
): {
  telemetryById: Record<string, CredentialTelemetry>;
  summary: VaultSummaryMetrics;
} {
  const telemetryById: Record<string, CredentialTelemetry> = {};
  let healthyCount = 0;
  let agingCount = 0;
  let criticalCount = 0;
  let expiredCount = 0;
  let compromisedCount = 0;
  let activeRotationsCount = 0;
  let maxBlastRadius = 0;
  let totalBurn = 0;

  for (const cred of credentials) {
    const telemetry = evaluateCredentialAging(cred, nowMs);
    telemetryById[cred.id] = telemetry;

    if (telemetry.health === 'healthy') healthyCount++;
    else if (telemetry.health === 'aging') agingCount++;
    else if (telemetry.health === 'critical') criticalCount++;
    else if (telemetry.health === 'expired') expiredCount++;
    else if (telemetry.health === 'compromised') compromisedCount++;

    if (cred.rotationPhase !== 'IDLE') activeRotationsCount++;
    if (telemetry.blastRadiusScore > maxBlastRadius) {
      maxBlastRadius = telemetry.blastRadiusScore;
    }
    totalBurn += telemetry.burnPercent;
  }

  return {
    telemetryById,
    summary: {
      totalCount: credentials.length,
      healthyCount,
      agingCount,
      criticalCount,
      expiredCount,
      compromisedCount,
      activeRotationsCount,
      maxBlastRadius,
      meanBurnPercent:
        credentials.length > 0
          ? Math.round((totalBurn / credentials.length) * 10) / 10
          : 0,
    },
  };
}

export function getTierRingRadius(tier: CredentialTier): number {
  return TIER_CONFIGS[tier].ringRadius;
}

/**
 * Computes deterministic polar coordinates on a 560x560 Astrolabe dial centered at (280, 280).
 */
export function computeOrbitalGeometry(
  credentials: VaultCredential[],
  nowMs: number,
  center = 280
): OrbitalNodeGeometry[] {
  return credentials.map((cred) => {
    const telemetry = evaluateCredentialAging(cred, nowMs);
    const tierCfg = TIER_CONFIGS[cred.tier];
    const angleDeg = ((cred.orbitalAzimuthDeg % 360) + 360) % 360;
    const angleRad = ((angleDeg - 90) * Math.PI) / 180;
    const x = Math.round((center + tierCfg.ringRadius * Math.cos(angleRad)) * 100) / 100;
    const y = Math.round((center + tierCfg.ringRadius * Math.sin(angleRad)) * 100) / 100;
    const arcSpanDeg = Math.max(12, Math.round(telemetry.burnRatio * 72 * 10) / 10);

    return {
      credentialId: cred.id,
      tier: cred.tier,
      ringIndex: tierCfg.ringIndex,
      ringRadius: tierCfg.ringRadius,
      angleDeg,
      angleRad,
      x,
      y,
      health: telemetry.health,
      rotationPhase: cred.rotationPhase,
      burnRatio: telemetry.burnRatio,
      arcStartDeg: angleDeg - arcSpanDeg / 2,
      arcEndDeg: angleDeg + arcSpanDeg / 2,
      dualKeyActive: telemetry.dualKeyActive,
      fractured: telemetry.health === 'compromised' || telemetry.health === 'expired',
    };
  });
}

function quickSyncFingerprint(secret: string): string {
  // Deterministic 16-hex visual tag for synchronous FSM transitions; UI also refreshes SHA-256 via WebCrypto.
  let h1 = 0x811c9dc5;
  let h2 = 0x9e3779b9;
  for (let i = 0; i < secret.length; i++) {
    const c = secret.charCodeAt(i);
    h1 = Math.imul(h1 ^ c, 0x01000193) >>> 0;
    h2 = Math.imul(h2 ^ (c + i), 0x85ebca6b) >>> 0;
  }
  return `tag:${h1.toString(16).padStart(8, '0')}${h2.toString(16).padStart(8, '0')}`;
}

export interface RotationTransitionResult {
  credential: VaultCredential;
  auditEntry: RotationAuditEntry;
}

/**
 * Step 1 of Zero-Downtime Dual-Key Rotation: IDLE -> STAGE_NEXT.
 */
export function stageNextKey(
  credential: VaultCredential,
  nowMs: number,
  candidateSecret?: string,
  candidateFingerprint?: string
): RotationTransitionResult {
  if (credential.rotationPhase !== 'IDLE') {
    throw new Error(
      `Cannot stage next key from phase ${credential.rotationPhase}; expected IDLE.`
    );
  }

  const prefix =
    credential.tier === 'webhook-hmac'
      ? 'hmac_demo_'
      : credential.tier === 'root-signing'
        ? 'rtk_'
        : credential.tier === 'mtls-cert'
          ? 'mtls_'
          : 'tok_';

  const nextSecret = candidateSecret ?? generateCryptographicSecret(prefix, 20);
  const nextFp = candidateFingerprint ?? quickSyncFingerprint(nextSecret);

  const updated: VaultCredential = {
    ...credential,
    stagedSecret: nextSecret,
    stagedFingerprint: nextFp,
    rotationPhase: 'STAGE_NEXT',
    rotationStartedAtMs: nowMs,
    dualVerifyTrafficPct: 0,
  };

  return {
    credential: updated,
    auditEntry: {
      id: `aud-${credential.id}-${nowMs}-stage`,
      timestampMs: nowMs,
      credentialId: credential.id,
      fromPhase: 'IDLE',
      toPhase: 'STAGE_NEXT',
      note: `Staged candidate key v${credential.version + 1} (${nextFp}) while v${credential.version} remains primary.`,
    },
  };
}

/**
 * Step 2 of Zero-Downtime Dual-Key Rotation: STAGE_NEXT -> DUAL_VERIFY.
 */
export function enterDualVerify(
  credential: VaultCredential,
  nowMs: number,
  initialTrafficPct = 50
): RotationTransitionResult {
  if (credential.rotationPhase !== 'STAGE_NEXT') {
    throw new Error(
      `Cannot enter DUAL_VERIFY from phase ${credential.rotationPhase}; expected STAGE_NEXT.`
    );
  }
  if (!credential.stagedSecret) {
    throw new Error('Cannot enter DUAL_VERIFY without a staged candidate secret.');
  }

  const updated: VaultCredential = {
    ...credential,
    rotationPhase: 'DUAL_VERIFY',
    dualVerifyTrafficPct: clamp(initialTrafficPct, 1, 100),
  };

  return {
    credential: updated,
    auditEntry: {
      id: `aud-${credential.id}-${nowMs}-dual`,
      timestampMs: nowMs,
      credentialId: credential.id,
      fromPhase: 'STAGE_NEXT',
      toPhase: 'DUAL_VERIFY',
      note: `Opened dual-key verification window for v${credential.version} + v${credential.version + 1}.`,
    },
  };
}

/**
 * Step 3a of Zero-Downtime Dual-Key Rotation: DUAL_VERIFY -> RETIRE_PREVIOUS.
 */
export function beginRetirePrevious(
  credential: VaultCredential,
  nowMs: number
): RotationTransitionResult {
  if (credential.rotationPhase !== 'DUAL_VERIFY') {
    throw new Error(
      `Cannot enter RETIRE_PREVIOUS from phase ${credential.rotationPhase}; expected DUAL_VERIFY.`
    );
  }

  const updated: VaultCredential = {
    ...credential,
    rotationPhase: 'RETIRE_PREVIOUS',
    dualVerifyTrafficPct: 100,
  };

  return {
    credential: updated,
    auditEntry: {
      id: `aud-${credential.id}-${nowMs}-retire-gate`,
      timestampMs: nowMs,
      credentialId: credential.id,
      fromPhase: 'DUAL_VERIFY',
      toPhase: 'RETIRE_PREVIOUS',
      note: `Marked v${credential.version} draining at 100% staged traffic; ready to seal v${credential.version + 1}.`,
    },
  };
}

/**
 * Step 3b of Zero-Downtime Dual-Key Rotation: RETIRE_PREVIOUS (or DUAL_VERIFY) -> IDLE.
 * Promotes staged key to active, resets TTL window, increments version, and clears fracture flags.
 */
export function retirePreviousKey(
  credential: VaultCredential,
  nowMs: number
): RotationTransitionResult {
  if (
    credential.rotationPhase !== 'RETIRE_PREVIOUS' &&
    credential.rotationPhase !== 'DUAL_VERIFY'
  ) {
    throw new Error(
      `Cannot retire previous key from phase ${credential.rotationPhase}; expected DUAL_VERIFY or RETIRE_PREVIOUS.`
    );
  }
  if (!credential.stagedSecret) {
    throw new Error('Cannot complete retirement without a staged secret.');
  }

  const fromPhase = credential.rotationPhase;
  const nextVersion = credential.version + 1;
  const freshExpiresAtMs = nowMs + credential.ttlDays * MS_PER_DAY;

  const updated: VaultCredential = {
    ...credential,
    version: nextVersion,
    issuedAtMs: nowMs,
    expiresAtMs: freshExpiresAtMs,
    activeSecret: credential.stagedSecret,
    activeFingerprint:
      credential.stagedFingerprint ?? quickSyncFingerprint(credential.stagedSecret),
    stagedSecret: null,
    stagedFingerprint: null,
    rotationPhase: 'IDLE',
    rotationStartedAtMs: null,
    dualVerifyTrafficPct: 0,
    compromised: false,
    compromiseReason: null,
  };

  return {
    credential: updated,
    auditEntry: {
      id: `aud-${credential.id}-${nowMs}-sealed`,
      timestampMs: nowMs,
      credentialId: credential.id,
      fromPhase,
      toPhase: 'IDLE',
      note: `Retired v${nextVersion - 1} and promoted v${nextVersion} as primary seal (${credential.ttlDays}d TTL).`,
    },
  };
}

/**
 * Safely aborts an active rotation before retirement without disrupting the active key.
 */
export function rollbackRotation(
  credential: VaultCredential,
  nowMs: number
): RotationTransitionResult {
  if (credential.rotationPhase === 'IDLE') {
    throw new Error('Cannot rollback rotation when credential is already IDLE.');
  }
  const fromPhase = credential.rotationPhase;
  const updated: VaultCredential = {
    ...credential,
    stagedSecret: null,
    stagedFingerprint: null,
    rotationPhase: 'IDLE',
    rotationStartedAtMs: null,
    dualVerifyTrafficPct: 0,
  };

  return {
    credential: updated,
    auditEntry: {
      id: `aud-${credential.id}-${nowMs}-rollback`,
      timestampMs: nowMs,
      credentialId: credential.id,
      fromPhase,
      toPhase: 'IDLE',
      note: `Rolled back staged v${credential.version + 1} candidate; v${credential.version} remains undisturbed.`,
    },
  };
}

/**
 * Flags a credential seal as compromised, fracturing its orbital ring state.
 */
export function flagCredentialCompromised(
  credential: VaultCredential,
  nowMs: number,
  reason = 'Anomalous signature replay detected outside egress CIDR'
): RotationTransitionResult {
  const updated: VaultCredential = {
    ...credential,
    compromised: true,
    compromiseReason: reason,
  };

  return {
    credential: updated,
    auditEntry: {
      id: `aud-${credential.id}-${nowMs}-compromised`,
      timestampMs: nowMs,
      credentialId: credential.id,
      fromPhase: credential.rotationPhase,
      toPhase: credential.rotationPhase,
      note: `Seal fractured crimson: ${reason}.`,
    },
  };
}

/**
 * Deterministic default vault inventory spanning all 4 tiers and lifecycle states.
 */
export function createDefaultVault(baseNowMs = Date.UTC(2026, 11, 3, 4, 0, 0)): {
  credentials: VaultCredential[];
  auditLog: RotationAuditEntry[];
} {
  const credentials: VaultCredential[] = [
    {
      id: 'cred-root-master',
      name: 'Vault Root Master Signer',
      tier: 'root-signing',
      algorithm: 'Ed25519-HSM',
      environment: 'production',
      privilegeScope: 'admin',
      ownerTeam: 'Platform Cryptography',
      version: 4,
      issuedAtMs: baseNowMs - 68 * MS_PER_DAY,
      expiresAtMs: baseNowMs + 112 * MS_PER_DAY,
      ttlDays: 180,
      activeSecret: 'rtk_live_9e4b7c218d0f4a6e92c3b1a874d2e5f0',
      activeFingerprint: 'sha256:9e4b7c218d0f4a6e',
      stagedSecret: null,
      stagedFingerprint: null,
      rotationPhase: 'IDLE',
      rotationStartedAtMs: null,
      dualVerifyTrafficPct: 0,
      compromised: false,
      compromiseReason: null,
      downstreamServices: ['kms-envelope', 'token-minter', 'audit-ledger', 'release-attestor'],
      orbitalAzimuthDeg: 28,
    },
    {
      id: 'cred-root-artifact',
      name: 'Artifact Provenance Root',
      tier: 'root-signing',
      algorithm: 'ECDSA P-384',
      environment: 'production',
      privilegeScope: 'sign',
      ownerTeam: 'Supply Chain Security',
      version: 2,
      issuedAtMs: baseNowMs - 115 * MS_PER_DAY,
      expiresAtMs: baseNowMs + 65 * MS_PER_DAY,
      ttlDays: 180,
      activeSecret: 'rtk_live_3c81d4f0a2b76e99104c8a237f91e8d4',
      activeFingerprint: 'sha256:3c81d4f0a2b76e99',
      stagedSecret: null,
      stagedFingerprint: null,
      rotationPhase: 'IDLE',
      rotationStartedAtMs: null,
      dualVerifyTrafficPct: 0,
      compromised: false,
      compromiseReason: null,
      downstreamServices: ['oci-registry', 'sbom-verifier', 'deploy-gate'],
      orbitalAzimuthDeg: 208,
    },
    {
      id: 'cred-hmac-billing',
      name: 'Billing Webhook HMAC',
      tier: 'webhook-hmac',
      algorithm: 'HMAC-SHA256',
      environment: 'production',
      privilegeScope: 'sign',
      ownerTeam: 'Payments Core',
      version: 7,
      issuedAtMs: baseNowMs - 58 * MS_PER_DAY,
      expiresAtMs: baseNowMs + 32 * MS_PER_DAY,
      ttlDays: 90,
      activeSecret: 'hmac_demo_4a9f82c1d7e05b3391a8f0c2e4b7d910',
      activeFingerprint: 'sha256:4a9f82c1d7e05b33',
      stagedSecret: 'hmac_demo_7e2d90b4f1a68c5503e9d4b2a7c1f862',
      stagedFingerprint: 'sha256:7e2d90b4f1a68c55',
      rotationPhase: 'DUAL_VERIFY',
      rotationStartedAtMs: baseNowMs - 2 * MS_PER_HOUR,
      dualVerifyTrafficPct: 64,
      compromised: false,
      compromiseReason: null,
      downstreamServices: ['stripe-ingestor', 'invoice-worker', 'ledger-reconciler'],
      orbitalAzimuthDeg: 74,
    },
    {
      id: 'cred-hmac-github',
      name: 'GitHub Event Receiver Secret',
      tier: 'webhook-hmac',
      algorithm: 'HMAC-SHA256',
      environment: 'production',
      privilegeScope: 'write',
      ownerTeam: 'Developer Platform',
      version: 5,
      issuedAtMs: baseNowMs - 85 * MS_PER_DAY,
      expiresAtMs: baseNowMs + 5 * MS_PER_DAY,
      ttlDays: 90,
      activeSecret: 'hmac_demo_f1c804e9a7b32d61c509e8f4b2a17d3e',
      activeFingerprint: 'sha256:f1c804e9a7b32d61',
      stagedSecret: null,
      stagedFingerprint: null,
      rotationPhase: 'IDLE',
      rotationStartedAtMs: null,
      dualVerifyTrafficPct: 0,
      compromised: false,
      compromiseReason: null,
      downstreamServices: ['ci-dispatcher', 'pr-check-bridge'],
      orbitalAzimuthDeg: 256,
    },
    {
      id: 'cred-mtls-edge',
      name: 'Edge Ingress mTLS Leaf',
      tier: 'mtls-cert',
      algorithm: 'X.509 ECDSA-P256',
      environment: 'production',
      privilegeScope: 'admin',
      ownerTeam: 'Edge Infrastructure',
      version: 9,
      issuedAtMs: baseNowMs - 42 * MS_PER_DAY,
      expiresAtMs: baseNowMs + 18 * MS_PER_DAY,
      ttlDays: 60,
      activeSecret: 'mtls_8b14e6f2c9a03d77b412e5a9f0c38d61',
      activeFingerprint: 'sha256:8b14e6f2c9a03d77',
      stagedSecret: null,
      stagedFingerprint: null,
      rotationPhase: 'IDLE',
      rotationStartedAtMs: null,
      dualVerifyTrafficPct: 0,
      compromised: true,
      compromiseReason: 'Unexpected SAN leaf clone observed on staging-west-2',
      downstreamServices: ['api-gateway', 'waf-proxy', 'grpc-router', 'auth-edge'],
      orbitalAzimuthDeg: 132,
    },
    {
      id: 'cred-mtls-mesh',
      name: 'Service Mesh Intermediate CA',
      tier: 'mtls-cert',
      algorithm: 'X.509 RSA-4096',
      environment: 'production',
      privilegeScope: 'sign',
      ownerTeam: 'Zero-Trust Mesh',
      version: 3,
      issuedAtMs: baseNowMs - 16 * MS_PER_DAY,
      expiresAtMs: baseNowMs + 44 * MS_PER_DAY,
      ttlDays: 60,
      activeSecret: 'mtls_2d7a91c4e8b06f55a193c7e2d4f80b12',
      activeFingerprint: 'sha256:2d7a91c4e8b06f55',
      stagedSecret: null,
      stagedFingerprint: null,
      rotationPhase: 'IDLE',
      rotationStartedAtMs: null,
      dualVerifyTrafficPct: 0,
      compromised: false,
      compromiseReason: null,
      downstreamServices: ['envoy-control', 'spiffe-workload', 'vault-agent'],
      orbitalAzimuthDeg: 314,
    },
    {
      id: 'cred-token-runner',
      name: 'CI/CD Release Runner Token',
      tier: 'api-tokens',
      algorithm: 'Opaque-256',
      environment: 'production',
      privilegeScope: 'write',
      ownerTeam: 'Release Engineering',
      version: 11,
      issuedAtMs: baseNowMs - 32 * MS_PER_DAY,
      expiresAtMs: baseNowMs - 2 * MS_PER_DAY,
      ttlDays: 30,
      activeSecret: 'tok_6e09c3a7b2d41f88e507a9c1b3d64f20',
      activeFingerprint: 'sha256:6e09c3a7b2d41f88',
      stagedSecret: null,
      stagedFingerprint: null,
      rotationPhase: 'IDLE',
      rotationStartedAtMs: null,
      dualVerifyTrafficPct: 0,
      compromised: false,
      compromiseReason: null,
      downstreamServices: ['artifact-publisher', 'cdn-purger'],
      orbitalAzimuthDeg: 170,
    },
    {
      id: 'cred-token-telemetry',
      name: 'Observability Ingest Token',
      tier: 'api-tokens',
      algorithm: 'Opaque-256',
      environment: 'staging',
      privilegeScope: 'read',
      ownerTeam: 'SRE Telemetry',
      version: 6,
      issuedAtMs: baseNowMs - 17 * MS_PER_DAY,
      expiresAtMs: baseNowMs + 13 * MS_PER_DAY,
      ttlDays: 30,
      activeSecret: 'tok_1f5b84d2c6a90e77b382d1f4c9e05a63',
      activeFingerprint: 'sha256:1f5b84d2c6a90e77',
      stagedSecret: null,
      stagedFingerprint: null,
      rotationPhase: 'IDLE',
      rotationStartedAtMs: null,
      dualVerifyTrafficPct: 0,
      compromised: false,
      compromiseReason: null,
      downstreamServices: ['otel-collector', 'trace-sink'],
      orbitalAzimuthDeg: 348,
    },
  ];

  const auditLog: RotationAuditEntry[] = [
    {
      id: 'aud-init-1',
      timestampMs: baseNowMs - 2 * MS_PER_HOUR,
      credentialId: 'cred-hmac-billing',
      fromPhase: 'STAGE_NEXT',
      toPhase: 'DUAL_VERIFY',
      note: 'Opened dual-key verification window for v7 + v8 across 3 webhook consumers.',
    },
    {
      id: 'aud-init-2',
      timestampMs: baseNowMs - 45 * 60_000,
      credentialId: 'cred-mtls-edge',
      fromPhase: 'IDLE',
      toPhase: 'IDLE',
      note: 'Seal fractured crimson: Unexpected SAN leaf clone observed on staging-west-2.',
    },
  ];

  return { credentials, auditLog };
}
