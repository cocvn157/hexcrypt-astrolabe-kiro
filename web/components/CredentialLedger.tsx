import {
  TIER_CONFIGS,
  type CredentialHealth,
  type CredentialTelemetry,
  type RotationAuditEntry,
  type VaultCredential,
} from '@shared/vaultObservatory';

interface CredentialLedgerProps {
  credentials: VaultCredential[];
  telemetryById: Record<string, CredentialTelemetry>;
  selectedId: string;
  auditLog: RotationAuditEntry[];
  onSelectCredential: (id: string) => void;
}

const DOT_CLASS: Record<CredentialHealth, string> = {
  healthy: 'bg-[#34D399]',
  aging: 'bg-[#C89B3C]',
  critical: 'bg-[#E5A84B]',
  expired: 'bg-[#F87171]',
  compromised: 'bg-[#F87171]',
};

export function CredentialLedger({
  credentials,
  telemetryById,
  selectedId,
  auditLog,
  onSelectCredential,
}: CredentialLedgerProps) {
  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
      {/* Credential Ledger */}
      <section
        aria-label="Vault credential ledger"
        className="lg:col-span-8 panel-surface rounded-[14px] p-5 overflow-hidden"
      >
        <div className="flex items-center justify-between gap-2 mb-3">
          <h3 className="font-display text-lg font-medium text-[#ECE7DC]">
            Credential ring ledger
          </h3>
          <span className="font-mono-tabular text-xs text-[#A59F93]">
            {credentials.length} seals tracked
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-[rgba(236,231,220,0.08)] text-[#A59F93]">
                <th className="py-2 pr-3 font-medium">Credential</th>
                <th className="py-2 px-3 font-medium">Ring tier</th>
                <th className="py-2 px-3 font-medium text-right">Remaining</th>
                <th className="py-2 px-3 font-medium text-right">Burn</th>
                <th className="py-2 px-3 font-medium text-right">Blast</th>
                <th className="py-2 pl-3 font-medium text-right">Rotation</th>
              </tr>
            </thead>
            <tbody>
              {credentials.map((cred) => {
                const tel = telemetryById[cred.id];
                const isSelected = cred.id === selectedId;
                return (
                  <tr
                    key={cred.id}
                    onClick={() => onSelectCredential(cred.id)}
                    className={`border-b border-[rgba(236,231,220,0.05)] cursor-pointer transition-colors ${
                      isSelected
                        ? 'bg-[#181D26]'
                        : 'hover:bg-[#181D26]/60'
                    }`}
                  >
                    <td className="py-2.5 pr-3">
                      <div className="flex items-center gap-2.5">
                        <span
                          className={`h-2 w-2 rounded-full shrink-0 ${DOT_CLASS[tel.health]}`}
                        />
                        <span className="font-medium text-[#ECE7DC]">{cred.name}</span>
                      </div>
                    </td>
                    <td className="py-2.5 px-3 text-[#A59F93]">
                      {TIER_CONFIGS[cred.tier].label}
                    </td>
                    <td className="py-2.5 px-3 text-right font-mono-tabular text-[#ECE7DC]">
                      {tel.countdownLabel}
                    </td>
                    <td className="py-2.5 px-3 text-right font-mono-tabular text-[#A59F93]">
                      {tel.burnPercent.toFixed(1)}%
                    </td>
                    <td className="py-2.5 px-3 text-right font-mono-tabular text-[#ECE7DC]">
                      {tel.blastRadiusScore}
                    </td>
                    <td className="py-2.5 pl-3 text-right font-mono-tabular text-[#C89B3C]">
                      {cred.rotationPhase}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>

      {/* Audit Trail */}
      <section
        aria-label="Rotation audit log"
        className="lg:col-span-4 panel-surface rounded-[14px] p-5 flex flex-col gap-3"
      >
        <div className="flex items-center justify-between">
          <h3 className="font-display text-lg font-medium text-[#ECE7DC]">
            Rotation chronicle
          </h3>
          <span className="font-mono-tabular text-xs text-[#A59F93]">
            {auditLog.length} events
          </span>
        </div>

        <div className="flex flex-col gap-2 max-h-[260px] overflow-y-auto pr-1">
          {auditLog.map((entry) => (
            <div
              key={entry.id}
              className="well-surface rounded-[10px] p-3 text-xs flex flex-col gap-1"
            >
              <div className="flex items-center justify-between gap-2 font-mono-tabular text-[11px] text-[#C89B3C]">
                <span>
                  {entry.fromPhase} → {entry.toPhase}
                </span>
                <span className="text-[#6E6A61]">
                  {new Date(entry.timestampMs).toISOString().slice(11, 19)} UTC
                </span>
              </div>
              <p className="text-[#ECE7DC] leading-relaxed">{entry.note}</p>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
