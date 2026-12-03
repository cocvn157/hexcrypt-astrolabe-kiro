import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  KeyRound,
  RotateCcw,
  ShieldAlert,
} from 'lucide-react';
import {
  TIER_CONFIGS,
  type CredentialHealth,
  type CredentialTelemetry,
  type RotationPhase,
  type VaultCredential,
} from '@shared/vaultObservatory';

interface RotationInspectorProps {
  credential: VaultCredential;
  telemetry: CredentialTelemetry;
  onStageNext: (id: string) => void;
  onEnterDualVerify: (id: string) => void;
  onBeginRetire: (id: string) => void;
  onCompleteRetire: (id: string) => void;
  onRollback: (id: string) => void;
  onFlagCompromised: (id: string) => void;
}

const HEALTH_STYLE: Record<
  CredentialHealth,
  { label: string; dot: string; text: string }
> = {
  healthy: { label: 'Healthy', dot: 'bg-[#34D399]', text: 'text-[#34D399]' },
  aging: { label: 'Past half-life', dot: 'bg-[#C89B3C]', text: 'text-[#C89B3C]' },
  critical: { label: 'Critical expiry', dot: 'bg-[#E5A84B]', text: 'text-[#E5A84B]' },
  expired: { label: 'Expired', dot: 'bg-[#F87171]', text: 'text-[#F87171]' },
  compromised: { label: 'Fractured seal', dot: 'bg-[#F87171]', text: 'text-[#F87171]' },
};

const STEPS: { phase: RotationPhase; label: string; detail: string }[] = [
  {
    phase: 'STAGE_NEXT',
    label: 'Stage next',
    detail: 'Generate candidate key v+1',
  },
  {
    phase: 'DUAL_VERIFY',
    label: 'Dual verify',
    detail: 'Accept primary + staged',
  },
  {
    phase: 'RETIRE_PREVIOUS',
    label: 'Retire previous',
    detail: 'Drain & seal primary',
  },
];

function getStepIndex(phase: RotationPhase): number {
  if (phase === 'STAGE_NEXT') return 0;
  if (phase === 'DUAL_VERIFY') return 1;
  if (phase === 'RETIRE_PREVIOUS') return 2;
  return -1;
}

export function RotationInspector({
  credential,
  telemetry,
  onStageNext,
  onEnterDualVerify,
  onBeginRetire,
  onCompleteRetire,
  onRollback,
  onFlagCompromised,
}: RotationInspectorProps) {
  const healthMeta = HEALTH_STYLE[telemetry.health];
  const tierMeta = TIER_CONFIGS[credential.tier];
  const currentStepIdx = getStepIndex(credential.rotationPhase);

  return (
    <section
      aria-label="Selected credential inspector and rotation planner"
      className="panel-surface rounded-[14px] p-5 flex flex-col gap-4"
    >
      {/* Credential Title & Status */}
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="flex items-center gap-2 text-xs text-[#A59F93]">
            <span>{tierMeta.label}</span>
            <span className="text-[#6E6A61]">/</span>
            <span className="font-mono-tabular">{credential.algorithm}</span>
            <span className="text-[#6E6A61]">/</span>
            <span className="font-mono-tabular">v{credential.version}</span>
          </div>
          <h2 className="font-display text-xl font-medium text-[#ECE7DC] mt-1">
            {credential.name}
          </h2>
        </div>

        <div className="flex items-center gap-2 rounded-[8px] border border-[rgba(236,231,220,0.08)] bg-[#181D26] px-3 py-1.5 text-xs">
          <span className={`h-2 w-2 rounded-full ${healthMeta.dot}`} />
          <span className={healthMeta.text}>{healthMeta.label}</span>
        </div>
      </div>

      {/* Compromise / Expiry alert banner */}
      {credential.compromised && (
        <div className="flex items-start gap-2.5 rounded-[10px] border border-[#F87171]/35 bg-[#F87171]/10 px-3.5 py-2.5 text-xs text-[#ECE7DC]">
          <ShieldAlert className="w-4 h-4 text-[#F87171] shrink-0 mt-0.5" strokeWidth={1.5} />
          <div>
            <p className="font-medium text-[#F87171]">Compromised seal fractured</p>
            <p className="text-[#A59F93] mt-0.5">
              {credential.compromiseReason ?? 'Execute dual-key rotation to reseal this ring.'}
            </p>
          </div>
        </div>
      )}

      {/* Key metrics row (tabular-nums) */}
      <div className="grid grid-cols-3 gap-3">
        <div className="well-surface rounded-[10px] p-3">
          <div className="text-xs text-[#A59F93]">Remaining TTL</div>
          <div className="font-mono-tabular text-sm font-medium text-[#ECE7DC] mt-1">
            {telemetry.countdownLabel}
          </div>
        </div>
        <div className="well-surface rounded-[10px] p-3">
          <div className="text-xs text-[#A59F93]">Half-life gate</div>
          <div className="font-mono-tabular text-[13px] font-medium text-[#ECE7DC] mt-1 whitespace-nowrap">
            {telemetry.halfLifeLabel}
          </div>
        </div>
        <div className="well-surface rounded-[10px] p-3">
          <div className="text-xs text-[#A59F93]">Blast radius</div>
          <div className="flex items-baseline gap-1.5 mt-1">
            <span className="font-mono-tabular text-sm font-medium text-[#ECE7DC]">
              {telemetry.blastRadiusScore}
            </span>
            <span className="font-mono-tabular text-xs text-[#6E6A61]">/ 100</span>
          </div>
        </div>
      </div>

      {/* Key fingerprints & downstream services */}
      <div className="well-surface rounded-[10px] p-3.5 flex flex-col gap-2 text-xs">
        <div className="flex items-center justify-between gap-2">
          <span className="text-[#A59F93]">Active fingerprint</span>
          <code className="font-mono-tabular text-[#ECE7DC] truncate">
            {credential.activeFingerprint}
          </code>
        </div>
        {credential.stagedFingerprint && (
          <div className="flex items-center justify-between gap-2">
            <span className="text-[#34D399]">Staged candidate (v{credential.version + 1})</span>
            <code className="font-mono-tabular text-[#34D399] truncate">
              {credential.stagedFingerprint}
            </code>
          </div>
        )}
        <div className="flex items-center justify-between gap-2 pt-1 border-t border-[rgba(236,231,220,0.06)]">
          <span className="text-[#A59F93]">Downstream services</span>
          <span className="font-mono-tabular text-[#ECE7DC] text-right">
            {credential.downstreamServices.join(', ')}
          </span>
        </div>
      </div>

      {/* Zero-Downtime Dual-Key Rotation Planner */}
      <div className="flex flex-col gap-3 pt-1">
        <div className="flex items-center justify-between">
          <span className="text-xs font-medium text-[#ECE7DC]">
            Dual-key rotation sequence
          </span>
          <span className="font-mono-tabular text-xs text-[#A59F93]">
            Phase: {credential.rotationPhase}
          </span>
        </div>

        <div className="grid grid-cols-3 gap-2">
          {STEPS.map((step, idx) => {
            const isActive = idx === currentStepIdx;
            const isComplete = currentStepIdx > idx;
            return (
              <div
                key={step.phase}
                className={`rounded-[10px] border p-2.5 transition-colors ${
                  isActive
                    ? 'border-[#C89B3C]/60 bg-[#C89B3C]/10'
                    : isComplete
                      ? 'border-[#34D399]/35 bg-[#34D399]/8'
                      : 'border-[rgba(236,231,220,0.08)] bg-[#181D26]'
                }`}
              >
                <div className="flex items-center justify-between text-xs">
                  <span className="font-mono-tabular text-[#A59F93]">0{idx + 1}</span>
                  {isComplete && (
                    <CheckCircle2 className="w-3.5 h-3.5 text-[#34D399]" strokeWidth={1.5} />
                  )}
                </div>
                <div className="text-xs font-medium text-[#ECE7DC] mt-1">{step.label}</div>
                <div className="text-[11px] text-[#A59F93] mt-0.5 leading-tight">
                  {step.detail}
                </div>
              </div>
            );
          })}
        </div>

        {/* Phase Action Buttons */}
        <div className="flex flex-wrap items-center gap-2 pt-1">
          {credential.rotationPhase === 'IDLE' && (
            <>
              <button
                type="button"
                onClick={() => onStageNext(credential.id)}
                className="inline-flex items-center gap-2 rounded-[8px] bg-[#C89B3C] px-3.5 py-2 text-xs font-medium text-[#090B0E] hover:bg-[#D4AA4E] transition-colors cursor-pointer"
              >
                <KeyRound className="w-4 h-4" strokeWidth={1.5} />
                <span>Stage next key</span>
              </button>
              {!credential.compromised && (
                <button
                  type="button"
                  onClick={() => onFlagCompromised(credential.id)}
                  className="inline-flex items-center gap-2 rounded-[8px] border border-[#F87171]/35 bg-transparent px-3 py-2 text-xs font-medium text-[#F87171] hover:bg-[#F87171]/10 transition-colors cursor-pointer"
                >
                  <AlertTriangle className="w-4 h-4" strokeWidth={1.5} />
                  <span>Simulate compromise</span>
                </button>
              )}
            </>
          )}

          {credential.rotationPhase === 'STAGE_NEXT' && (
            <>
              <button
                type="button"
                onClick={() => onEnterDualVerify(credential.id)}
                className="inline-flex items-center gap-2 rounded-[8px] bg-[#C89B3C] px-3.5 py-2 text-xs font-medium text-[#090B0E] hover:bg-[#D4AA4E] transition-colors cursor-pointer"
              >
                <ArrowRight className="w-4 h-4" strokeWidth={1.5} />
                <span>Activate dual verify</span>
              </button>
              <button
                type="button"
                onClick={() => onRollback(credential.id)}
                className="inline-flex items-center gap-2 rounded-[8px] border border-[rgba(236,231,220,0.14)] px-3 py-2 text-xs font-medium text-[#A59F93] hover:text-[#ECE7DC] transition-colors cursor-pointer"
              >
                <RotateCcw className="w-4 h-4" strokeWidth={1.5} />
                <span>Rollback</span>
              </button>
            </>
          )}

          {credential.rotationPhase === 'DUAL_VERIFY' && (
            <>
              <button
                type="button"
                onClick={() => onBeginRetire(credential.id)}
                className="inline-flex items-center gap-2 rounded-[8px] bg-[#C89B3C] px-3.5 py-2 text-xs font-medium text-[#090B0E] hover:bg-[#D4AA4E] transition-colors cursor-pointer"
              >
                <ArrowRight className="w-4 h-4" strokeWidth={1.5} />
                <span>Enter retire gate</span>
              </button>
              <button
                type="button"
                onClick={() => onRollback(credential.id)}
                className="inline-flex items-center gap-2 rounded-[8px] border border-[rgba(236,231,220,0.14)] px-3 py-2 text-xs font-medium text-[#A59F93] hover:text-[#ECE7DC] transition-colors cursor-pointer"
              >
                <RotateCcw className="w-4 h-4" strokeWidth={1.5} />
                <span>Rollback</span>
              </button>
            </>
          )}

          {credential.rotationPhase === 'RETIRE_PREVIOUS' && (
            <>
              <button
                type="button"
                onClick={() => onCompleteRetire(credential.id)}
                className="inline-flex items-center gap-2 rounded-[8px] bg-[#34D399] px-3.5 py-2 text-xs font-medium text-[#090B0E] hover:bg-[#4ADE80] transition-colors cursor-pointer"
              >
                <CheckCircle2 className="w-4 h-4" strokeWidth={1.5} />
                <span>Retire previous & seal v{credential.version + 1}</span>
              </button>
              <button
                type="button"
                onClick={() => onRollback(credential.id)}
                className="inline-flex items-center gap-2 rounded-[8px] border border-[rgba(236,231,220,0.14)] px-3 py-2 text-xs font-medium text-[#A59F93] hover:text-[#ECE7DC] transition-colors cursor-pointer"
              >
                <RotateCcw className="w-4 h-4" strokeWidth={1.5} />
                <span>Abort cutover</span>
              </button>
            </>
          )}
        </div>
      </div>
    </section>
  );
}
