import { useMemo, useState } from 'react';
import { Clock, Download, RotateCcw } from 'lucide-react';
import {
  MS_PER_DAY,
  TIER_CONFIGS,
  TIER_ORDER,
  beginRetirePrevious,
  computeKeyFingerprint,
  createDefaultVault,
  enterDualVerify,
  evaluateVaultSnapshot,
  flagCredentialCompromised,
  retirePreviousKey,
  rollbackRotation,
  stageNextKey,
  type CredentialTier,
  type RotationAuditEntry,
  type RotationTransitionResult,
  type VaultCredential,
} from '@shared/vaultObservatory';
import { AstrolabeDial } from '@web/components/AstrolabeDial';
import { RotationInspector } from '@web/components/RotationInspector';
import { HmacObservatory } from '@web/components/HmacObservatory';
import { CredentialLedger } from '@web/components/CredentialLedger';

const BASE_EPOCH_MS = Date.UTC(2026, 11, 3, 4, 0, 0);

const HORIZON_OPTIONS = [
  { label: 'Live', offsetDays: 0 },
  { label: '+7d', offsetDays: 7 },
  { label: '+14d', offsetDays: 14 },
  { label: '+30d', offsetDays: 30 },
  { label: '+60d', offsetDays: 60 },
];

export function App() {
  const initialVault = useMemo(() => createDefaultVault(BASE_EPOCH_MS), []);
  const [credentials, setCredentials] = useState<VaultCredential[]>(
    initialVault.credentials
  );
  const [auditLog, setAuditLog] = useState<RotationAuditEntry[]>(
    initialVault.auditLog
  );
  const [selectedId, setSelectedId] = useState<string>('cred-hmac-billing');
  const [tierFilter, setTierFilter] = useState<CredentialTier | 'all'>('all');
  const [horizonDays, setHorizonDays] = useState<number>(0);

  const effectiveNowMs = BASE_EPOCH_MS + horizonDays * MS_PER_DAY;

  const { telemetryById, summary } = useMemo(
    () => evaluateVaultSnapshot(credentials, effectiveNowMs),
    [credentials, effectiveNowMs]
  );

  const selectedCred =
    credentials.find((c) => c.id === selectedId) ?? credentials[0];
  const selectedTelemetry = telemetryById[selectedCred.id];

  const applyTransition = (
    id: string,
    transitionFn: (cred: VaultCredential, nowMs: number) => RotationTransitionResult
  ) => {
    setCredentials((prev) =>
      prev.map((item) => {
        if (item.id !== id) return item;
        const result = transitionFn(item, effectiveNowMs);
        setAuditLog((log) => [result.auditEntry, ...log]);
        return result.credential;
      })
    );
  };

  const handleStageNext = (id: string) => {
    let stagedSecretForFp: string | null = null;
    setCredentials((prev) =>
      prev.map((item) => {
        if (item.id !== id) return item;
        const result = stageNextKey(item, effectiveNowMs);
        stagedSecretForFp = result.credential.stagedSecret;
        setAuditLog((log) => [result.auditEntry, ...log]);
        return result.credential;
      })
    );

    if (stagedSecretForFp) {
      const capturedSecret = stagedSecretForFp;
      void computeKeyFingerprint(capturedSecret).then((shaFp) => {
        setCredentials((prev) =>
          prev.map((item) =>
            item.id === id && item.stagedSecret === capturedSecret
              ? { ...item, stagedFingerprint: shaFp }
              : item
          )
        );
      });
    }
  };

  const handleResetVault = () => {
    const fresh = createDefaultVault(BASE_EPOCH_MS);
    setCredentials(fresh.credentials);
    setAuditLog(fresh.auditLog);
    setSelectedId('cred-hmac-billing');
    setTierFilter('all');
    setHorizonDays(0);
  };

  const handleExportAudit = () => {
    const payload = JSON.stringify(
      {
        exportedAt: new Date(effectiveNowMs).toISOString(),
        summary,
        auditLog,
      },
      null,
      2
    );
    const blob = new Blob([payload], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = 'hexcrypt-astrolabe-audit.json';
    anchor.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="min-h-screen bg-[#090B0E] text-[#ECE7DC]">
      <div className="mx-auto max-w-[1440px] px-4 sm:px-6 py-4 flex flex-col gap-4">
        {/* Top Observatory Header */}
        <header className="panel-surface rounded-[14px] px-5 py-3 flex flex-col xl:flex-row xl:items-center xl:justify-between gap-3">
          <div className="flex items-center gap-3 min-w-0">
            {/* Inline Horological Crest */}
            <svg
              viewBox="0 0 36 36"
              className="w-8 h-8 shrink-0"
              aria-hidden="true"
            >
              <circle
                cx="18"
                cy="18"
                r="15"
                fill="#181D26"
                stroke="#C89B3C"
                strokeWidth="1.5"
              />
              <circle
                cx="18"
                cy="18"
                r="9.5"
                fill="none"
                stroke="#ECE7DC"
                strokeOpacity="0.35"
                strokeWidth="1"
              />
              <path
                d="M18 3v5M18 28v5M3 18h5M28 18h5"
                stroke="#C89B3C"
                strokeWidth="1.4"
                strokeLinecap="round"
              />
              <circle cx="18" cy="18" r="2.5" fill="#C89B3C" />
              <circle cx="27" cy="11" r="2.2" fill="#34D399" />
            </svg>
            <div className="min-w-0">
              <h1 className="font-display text-xl font-medium tracking-tight text-[#ECE7DC]">
                HexCrypt Astrolabe
              </h1>
              <p className="text-xs text-[#A59F93] truncate">
                Secret-rotation observatory, TLS expiry horizon, and WebCrypto HMAC-SHA256 verifier
              </p>
            </div>
          </div>

          {/* 4 Compact Summary Metrics + Quiet Actions */}
          <div className="flex flex-wrap items-center gap-2.5 shrink-0">
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-xs">
              <div className="well-surface rounded-[8px] px-2.5 py-1.5 flex items-baseline gap-2">
                <span className="text-[#A59F93]">Healthy</span>
                <span className="font-mono-tabular text-sm font-medium text-[#34D399]">
                  {summary.healthyCount}
                </span>
              </div>
              <div className="well-surface rounded-[8px] px-2.5 py-1.5 flex items-baseline gap-2">
                <span className="text-[#A59F93]">Critical</span>
                <span className="font-mono-tabular text-sm font-medium text-[#E5A84B]">
                  {summary.criticalCount + summary.expiredCount}
                </span>
              </div>
              <div className="well-surface rounded-[8px] px-2.5 py-1.5 flex items-baseline gap-2">
                <span className="text-[#A59F93]">Fractured</span>
                <span className="font-mono-tabular text-sm font-medium text-[#F87171]">
                  {summary.compromisedCount}
                </span>
              </div>
              <div className="well-surface rounded-[8px] px-2.5 py-1.5 flex items-baseline gap-2">
                <span className="text-[#A59F93]">Rotations</span>
                <span className="font-mono-tabular text-sm font-medium text-[#C89B3C]">
                  {summary.activeRotationsCount}
                </span>
              </div>
            </div>

            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={handleExportAudit}
                className="inline-flex items-center gap-1.5 rounded-[8px] border border-[rgba(236,231,220,0.1)] bg-[#181D26] px-2.5 py-1.5 text-xs text-[#ECE7DC] hover:border-[#C89B3C]/50 transition-colors cursor-pointer"
              >
                <Download className="w-4 h-4 text-[#C89B3C]" strokeWidth={1.5} />
                <span>Export audit</span>
              </button>
              <button
                type="button"
                onClick={handleResetVault}
                className="inline-flex items-center gap-1.5 rounded-[8px] border border-[rgba(236,231,220,0.1)] px-2.5 py-1.5 text-xs text-[#A59F93] hover:text-[#ECE7DC] transition-colors cursor-pointer"
              >
                <RotateCcw className="w-4 h-4" strokeWidth={1.5} />
                <span>Reset</span>
              </button>
            </div>
          </div>
        </header>

        {/* Primary Observatory Grid */}
        <main className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
          {/* Left Hero Visual: Mechanical Astrolabe Dial (7/12 cols) */}
          <section
            aria-label="Mechanical Astrolabe Dial"
            className="lg:col-span-7 panel-surface rounded-[14px] p-5 flex flex-col gap-4"
          >
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="font-display text-lg font-medium text-[#ECE7DC]">
                  Orbital cryptex dial
                </h2>
                <p className="text-xs text-[#A59F93]">
                  Select any orbital seal to inspect TTL tension or trigger dual-key rotation
                </p>
              </div>

              {/* Time-Horizon Scrubber */}
              <div className="flex items-center gap-1.5 rounded-[8px] border border-[rgba(236,231,220,0.08)] bg-[#181D26] p-1 text-xs">
                <Clock className="w-3.5 h-3.5 text-[#C89B3C] ml-1.5" strokeWidth={1.5} />
                {HORIZON_OPTIONS.map((opt) => (
                  <button
                    key={opt.offsetDays}
                    type="button"
                    onClick={() => setHorizonDays(opt.offsetDays)}
                    className={`rounded-[6px] px-2 py-1 font-mono-tabular transition-colors cursor-pointer ${
                      horizonDays === opt.offsetDays
                        ? 'bg-[#C89B3C] text-[#090B0E] font-medium'
                        : 'text-[#A59F93] hover:text-[#ECE7DC]'
                    }`}
                  >
                    {opt.label}
                  </button>
                ))}
              </div>
            </div>

            <div className="well-surface rounded-[12px] p-3 sm:p-4">
              <AstrolabeDial
                credentials={credentials}
                telemetryById={telemetryById}
                selectedId={selectedCred.id}
                tierFilter={tierFilter}
                nowMs={effectiveNowMs}
                onSelectCredential={setSelectedId}
              />
            </div>

            {/* Ring Filter & Semantic Legend */}
            <div className="flex flex-wrap items-center justify-between gap-3 text-xs">
              <div className="flex flex-wrap items-center gap-1.5">
                <button
                  type="button"
                  onClick={() => setTierFilter('all')}
                  className={`rounded-[8px] border px-2.5 py-1 transition-colors cursor-pointer ${
                    tierFilter === 'all'
                      ? 'border-[#C89B3C]/60 bg-[#C89B3C]/12 text-[#ECE7DC]'
                      : 'border-[rgba(236,231,220,0.08)] text-[#A59F93] hover:text-[#ECE7DC]'
                  }`}
                >
                  All rings
                </button>
                {TIER_ORDER.map((tier) => (
                  <button
                    key={tier}
                    type="button"
                    onClick={() => setTierFilter(tier)}
                    className={`rounded-[8px] border px-2.5 py-1 transition-colors cursor-pointer ${
                      tierFilter === tier
                        ? 'border-[#C89B3C]/60 bg-[#C89B3C]/12 text-[#ECE7DC]'
                        : 'border-[rgba(236,231,220,0.08)] text-[#A59F93] hover:text-[#ECE7DC]'
                    }`}
                  >
                    {TIER_CONFIGS[tier].label}
                  </button>
                ))}
              </div>

              <div className="flex flex-wrap items-center gap-3 text-[#A59F93]">
                <span className="inline-flex items-center gap-1.5">
                  <span className="h-2 w-2 rounded-full bg-[#34D399]" />
                  Healthy
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <span className="h-2 w-2 rounded-full bg-[#C89B3C]" />
                  Aging
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <span className="h-2 w-2 rounded-full bg-[#E5A84B]" />
                  Critical
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <span className="h-2 w-2 rounded-full bg-[#F87171]" />
                  Fractured
                </span>
              </div>
            </div>
          </section>

          {/* Right Workbench: Seal Inspector + WebCrypto HMAC Observatory (5/12 cols) */}
          <div className="lg:col-span-5 flex flex-col gap-5">
            <RotationInspector
              credential={selectedCred}
              telemetry={selectedTelemetry}
              onStageNext={handleStageNext}
              onEnterDualVerify={(id) =>
                applyTransition(id, (cred, now) => enterDualVerify(cred, now))
              }
              onBeginRetire={(id) =>
                applyTransition(id, (cred, now) => beginRetirePrevious(cred, now))
              }
              onCompleteRetire={(id) =>
                applyTransition(id, (cred, now) => retirePreviousKey(cred, now))
              }
              onRollback={(id) =>
                applyTransition(id, (cred, now) => rollbackRotation(cred, now))
              }
              onFlagCompromised={(id) =>
                applyTransition(id, (cred, now) => flagCredentialCompromised(cred, now))
              }
            />

            <HmacObservatory credential={selectedCred} />
          </div>
        </main>

        {/* Bottom Ledger & Audit Chronicle */}
        <CredentialLedger
          credentials={credentials}
          telemetryById={telemetryById}
          selectedId={selectedCred.id}
          auditLog={auditLog}
          onSelectCredential={setSelectedId}
        />
      </div>
    </div>
  );
}
