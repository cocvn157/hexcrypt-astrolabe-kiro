import type { KeyboardEvent } from 'react';
import {
  TIER_CONFIGS,
  TIER_ORDER,
  computeOrbitalGeometry,
  type CredentialHealth,
  type CredentialTelemetry,
  type CredentialTier,
  type VaultCredential,
} from '@shared/vaultObservatory';

interface AstrolabeDialProps {
  credentials: VaultCredential[];
  telemetryById: Record<string, CredentialTelemetry>;
  selectedId: string;
  tierFilter: CredentialTier | 'all';
  nowMs: number;
  onSelectCredential: (id: string) => void;
}

const CENTER = 280;

const HEALTH_COLOR: Record<CredentialHealth, string> = {
  healthy: '#34D399',
  aging: '#C89B3C',
  critical: '#E5A84B',
  expired: '#F87171',
  compromised: '#F87171',
};

function polarPoint(radius: number, angleDeg: number): { x: number; y: number } {
  const rad = ((angleDeg - 90) * Math.PI) / 180;
  return {
    x: Math.round((CENTER + radius * Math.cos(rad)) * 100) / 100,
    y: Math.round((CENTER + radius * Math.sin(rad)) * 100) / 100,
  };
}

function describeArc(
  radius: number,
  startDeg: number,
  endDeg: number
): string {
  const start = polarPoint(radius, startDeg);
  const end = polarPoint(radius, endDeg);
  const span = ((endDeg - startDeg) % 360 + 360) % 360;
  const largeArcFlag = span > 180 ? 1 : 0;
  return `M ${start.x} ${start.y} A ${radius} ${radius} 0 ${largeArcFlag} 1 ${end.x} ${end.y}`;
}

export function AstrolabeDial({
  credentials,
  telemetryById,
  selectedId,
  tierFilter,
  nowMs,
  onSelectCredential,
}: AstrolabeDialProps) {
  const nodes = computeOrbitalGeometry(credentials, nowMs, CENTER);
  const selectedNode = nodes.find((node) => node.credentialId === selectedId) ?? nodes[0];
  const selectedCred = credentials.find((c) => c.id === selectedId) ?? credentials[0];
  const selectedTelemetry = selectedCred ? telemetryById[selectedCred.id] : undefined;

  const degreeTicks = Array.from({ length: 72 }, (_, idx) => {
    const deg = idx * 5;
    const isMajor = deg % 30 === 0;
    const isMedium = deg % 15 === 0;
    const outerR = 262;
    const innerR = isMajor ? 248 : isMedium ? 253 : 257;
    const p1 = polarPoint(innerR, deg);
    const p2 = polarPoint(outerR, deg);
    return { deg, isMajor, p1, p2 };
  });

  const handleKeyDown = (event: KeyboardEvent<SVGGElement>, id: string) => {
    if (event.key === 'Enter' || event.key === ' ') {
      event.preventDefault();
      onSelectCredential(id);
    }
  };

  return (
    <div className="relative flex flex-col items-center justify-center">
      <svg
        viewBox="-14 -14 588 588"
        className="w-full max-w-[448px] h-auto select-none"
        role="img"
        aria-label="Mechanical Astrolabe credential orbital dial"
      >
        <defs>
          <radialGradient id="astrolabe-well-depth" cx="50%" cy="50%" r="50%">
            <stop offset="0%" stopColor="#1B212C" />
            <stop offset="72%" stopColor="#141922" />
            <stop offset="100%" stopColor="#0E1218" />
          </radialGradient>
        </defs>

        {/* Decorative Dial Background (non-interactive) */}
        <g pointerEvents="none">
          <circle
            cx={CENTER}
            cy={CENTER}
            r={268}
            fill="url(#astrolabe-well-depth)"
            stroke="rgba(200, 155, 60, 0.34)"
            strokeWidth={1.5}
          />
          <circle
            cx={CENTER}
            cy={CENTER}
            r={246}
            fill="none"
            stroke="rgba(236, 231, 220, 0.08)"
            strokeWidth={1}
          />

          {/* Horological crosshairs */}
          <line
            x1={CENTER}
            y1={28}
            x2={CENTER}
            y2={532}
            stroke="rgba(236, 231, 220, 0.05)"
            strokeWidth={1}
          />
          <line
            x1={28}
            y1={CENTER}
            x2={532}
            y2={CENTER}
            stroke="rgba(236, 231, 220, 0.05)"
            strokeWidth={1}
          />

          {/* Degree ticks */}
          {degreeTicks.map((tick) => (
            <line
              key={tick.deg}
              x1={tick.p1.x}
              y1={tick.p1.y}
              x2={tick.p2.x}
              y2={tick.p2.y}
              stroke={
                tick.isMajor
                  ? 'rgba(200, 155, 60, 0.65)'
                  : 'rgba(236, 231, 220, 0.16)'
              }
              strokeWidth={tick.isMajor ? 1.5 : 0.9}
            />
          ))}

          {/* Cardinal azimuth readouts outside outer bezel */}
          {[
            { deg: 0, label: '000°', x: CENTER, y: 0 },
            { deg: 90, label: '090°', x: 561, y: CENTER + 3.5 },
            { deg: 180, label: '180°', x: CENTER, y: 566 },
            { deg: 270, label: '270°', x: -1, y: CENTER + 3.5 },
          ].map((cardinal) => (
            <text
              key={cardinal.deg}
              x={cardinal.x}
              y={cardinal.y}
              textAnchor="middle"
              className="font-mono-tabular fill-[#6E6A61] text-[10px]"
            >
              {cardinal.label}
            </text>
          ))}

          {/* Four concentric tier orbital rings */}
          {TIER_ORDER.map((tier) => {
            const cfg = TIER_CONFIGS[tier];
            const isDimmed = tierFilter !== 'all' && tierFilter !== tier;
            const labelPoint = polarPoint(cfg.ringRadius - 7, 290);
            return (
              <g
                key={tier}
                style={{
                  opacity: isDimmed ? 0.28 : 1,
                  transition: 'opacity 180ms cubic-bezier(0.2, 0.8, 0.2, 1)',
                }}
              >
                <circle
                  cx={CENTER}
                  cy={CENTER}
                  r={cfg.ringRadius}
                  fill="none"
                  stroke={
                    tierFilter === tier
                      ? 'rgba(200, 155, 60, 0.55)'
                      : 'rgba(200, 155, 60, 0.22)'
                  }
                  strokeWidth={tierFilter === tier ? 1.5 : 1}
                  strokeDasharray={tier === 'api-tokens' ? '4 4' : undefined}
                />
                <text
                  x={labelPoint.x}
                  y={labelPoint.y}
                  textAnchor="middle"
                  className="font-mono-tabular fill-[#A59F93] text-[9.5px]"
                >
                  {cfg.shortLabel}
                </text>
              </g>
            );
          })}

          {/* Rotating brass vernier alidade pointing at selected orbital seal */}
          {selectedNode && (
            <g
              style={{
                transform: `rotate(${selectedNode.angleDeg}deg)`,
                transformOrigin: `${CENTER}px ${CENTER}px`,
                transition: 'transform 320ms cubic-bezier(0.22, 1, 0.36, 1)',
              }}
            >
              <line
                x1={CENTER}
                y1={CENTER - 48}
                x2={CENTER}
                y2={CENTER - 245}
                stroke="rgba(200, 155, 60, 0.55)"
                strokeWidth={1.25}
                strokeDasharray="3 3"
              />
              <polygon
                points={`${CENTER},${CENTER - 248} ${CENTER - 4},${CENTER - 239} ${CENTER + 4},${CENTER - 239}`}
                fill="#C89B3C"
              />
            </g>
          )}
        </g>

        {/* Non-interactive orbital TTL arcs */}
        <g pointerEvents="none">
          {nodes.map((node) => {
            const color = HEALTH_COLOR[node.health];
            const isSelected = node.credentialId === selectedId;
            const isDimmed = tierFilter !== 'all' && tierFilter !== node.tier;
            const arcD = describeArc(node.ringRadius, node.arcStartDeg, node.arcEndDeg);
            return (
              <g
                key={`${node.credentialId}-arc`}
                style={{
                  opacity: isDimmed ? 0.25 : 1,
                  transition: 'opacity 180ms cubic-bezier(0.2, 0.8, 0.2, 1)',
                }}
              >
                <path
                  d={arcD}
                  fill="none"
                  stroke={color}
                  strokeWidth={isSelected ? 4 : 2.75}
                  strokeLinecap="round"
                  strokeOpacity={node.fractured ? 0.9 : 0.78}
                />
                {node.dualKeyActive && (
                  <>
                    <path
                      d={describeArc(
                        node.ringRadius + 6,
                        node.arcStartDeg + 4,
                        node.arcEndDeg - 4
                      )}
                      fill="none"
                      stroke="#34D399"
                      strokeWidth={2}
                      strokeLinecap="round"
                      strokeDasharray="4 3"
                    />
                    <path
                      d={describeArc(
                        node.ringRadius - 6,
                        node.arcStartDeg + 4,
                        node.arcEndDeg - 4
                      )}
                      fill="none"
                      stroke="#C89B3C"
                      strokeWidth={2}
                      strokeLinecap="round"
                    />
                  </>
                )}
              </g>
            );
          })}
        </g>

        {/* Interactive credential seal nodes (tight bounding box centered on node.x, node.y) */}
        {nodes.map((node) => {
          const cred = credentials.find((c) => c.id === node.credentialId);
          if (!cred) return null;
          const color = HEALTH_COLOR[node.health];
          const isSelected = node.credentialId === selectedId;
          const isDimmed = tierFilter !== 'all' && tierFilter !== node.tier;

          return (
            <g
              key={node.credentialId}
              role="button"
              tabIndex={0}
              aria-label={`${cred.name}, ${TIER_CONFIGS[cred.tier].label}, ${node.health}`}
              onClick={() => onSelectCredential(node.credentialId)}
              onKeyDown={(e) => handleKeyDown(e, node.credentialId)}
              className="cursor-pointer focus:outline-none"
              style={{
                opacity: isDimmed ? 0.25 : 1,
                transition: 'opacity 180ms cubic-bezier(0.2, 0.8, 0.2, 1)',
              }}
            >
              {isSelected && (
                <circle
                  cx={node.x}
                  cy={node.y}
                  r={14}
                  fill="none"
                  stroke="#ECE7DC"
                  strokeWidth={1.25}
                  strokeDasharray="3 2"
                />
              )}

              {node.fractured && (
                <g stroke="#F87171" strokeWidth={1.4} strokeLinecap="round">
                  <line x1={node.x - 10} y1={node.y - 10} x2={node.x - 5} y2={node.y - 5} />
                  <line x1={node.x + 10} y1={node.y - 10} x2={node.x + 5} y2={node.y - 5} />
                  <line x1={node.x - 10} y1={node.y + 10} x2={node.x - 5} y2={node.y + 5} />
                  <line x1={node.x + 10} y1={node.y + 10} x2={node.x + 5} y2={node.y + 5} />
                </g>
              )}

              <circle cx={node.x} cy={node.y} r={16} fill="rgba(0,0,0,0)" />

              <circle
                cx={node.x}
                cy={node.y}
                r={isSelected ? 8 : 6.5}
                fill="#090B0E"
                stroke={isSelected ? '#ECE7DC' : '#C89B3C'}
                strokeWidth={1.5}
              />
              <circle cx={node.x} cy={node.y} r={3.5} fill={color} />
            </g>
          );
        })}

        {/* Central Cryptex Escapement Hub */}
        <g pointerEvents="none">
          <circle
            cx={CENTER}
            cy={CENTER}
            r={48}
            fill="#090B0E"
            stroke="rgba(200, 155, 60, 0.52)"
            strokeWidth={1.5}
          />
          <circle
            cx={CENTER}
            cy={CENTER}
            r={42}
            fill="none"
            stroke="rgba(236, 231, 220, 0.1)"
            strokeWidth={1}
          />
          <text
            x={CENTER}
            y={CENTER - 10}
            textAnchor="middle"
            className="font-mono-tabular fill-[#A59F93] text-[10px]"
          >
            {selectedCred ? `v${selectedCred.version}` : 'Vault'}
          </text>
          <text
            x={CENTER}
            y={CENTER + 9}
            textAnchor="middle"
            className="font-mono-tabular fill-[#ECE7DC] text-[17px] font-medium"
          >
            {selectedTelemetry ? `${selectedTelemetry.burnPercent.toFixed(0)}%` : '0%'}
          </text>
          <text
            x={CENTER}
            y={CENTER + 24}
            textAnchor="middle"
            className="font-mono-tabular fill-[#C89B3C] text-[9.5px]"
          >
            {selectedCred?.rotationPhase === 'IDLE'
              ? 'TTL burn'
              : selectedCred?.rotationPhase ?? 'TTL burn'}
          </text>
        </g>
      </svg>
    </div>
  );
}
