import { useEffect, useState } from 'react';
import { Check, FileSignature, ShieldCheck, ShieldX, Zap } from 'lucide-react';
import {
  signWebhookPayload,
  verifyDualKeyWebhookSignature,
  type DualKeyVerificationResult,
  type SignatureEnvelopeFormat,
  type VaultCredential,
} from '@shared/vaultObservatory';

interface HmacObservatoryProps {
  credential: VaultCredential;
}

const DEFAULT_PAYLOAD =
  '{"event":"invoice.payment_succeeded","vault_epoch":20261203,"amount_cents":48200}';

export function HmacObservatory({ credential }: HmacObservatoryProps) {
  const [payload, setPayload] = useState(DEFAULT_PAYLOAD);
  const [format, setFormat] = useState<SignatureEnvelopeFormat>('stripe-v1');
  const [signingSlot, setSigningSlot] = useState<'primary' | 'staged'>('primary');
  const [signatureHeader, setSignatureHeader] = useState('');
  const [verification, setVerification] = useState<DualKeyVerificationResult | null>(null);
  const [busy, setBusy] = useState(false);

  const dualWindowOpen =
    credential.rotationPhase === 'DUAL_VERIFY' ||
    credential.rotationPhase === 'RETIRE_PREVIOUS';

  const canUseStaged = Boolean(credential.stagedSecret);

  const runSignAndVerify = async (
    slot: 'primary' | 'staged',
    nextPayload = payload,
    nextFormat = format
  ) => {
    setBusy(true);
    try {
      const secretToUse =
        slot === 'staged' && credential.stagedSecret
          ? credential.stagedSecret
          : credential.activeSecret;
      const envelope = await signWebhookPayload(
        secretToUse,
        nextPayload,
        1764734400,
        nextFormat
      );
      setSignatureHeader(envelope.headerValue);
      const res = await verifyDualKeyWebhookSignature(
        credential.activeSecret,
        credential.stagedSecret,
        nextPayload,
        envelope.headerValue,
        dualWindowOpen
      );
      setVerification(res);
    } finally {
      setBusy(false);
    }
  };

  useEffect(() => {
    const targetSlot =
      signingSlot === 'staged' && !credential.stagedSecret ? 'primary' : signingSlot;
    if (targetSlot !== signingSlot) {
      setSigningSlot(targetSlot);
    }
    void runSignAndVerify(targetSlot, payload, format);
    // Re-sign automatically when selected credential or rotation phase shifts
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [credential.id, credential.activeSecret, credential.stagedSecret, credential.rotationPhase]);

  const handleManualVerify = async () => {
    setBusy(true);
    try {
      const res = await verifyDualKeyWebhookSignature(
        credential.activeSecret,
        credential.stagedSecret,
        payload,
        signatureHeader,
        dualWindowOpen
      );
      setVerification(res);
    } finally {
      setBusy(false);
    }
  };

  const handleTamperPayload = async () => {
    const tampered = payload.includes('48200')
      ? payload.replace('48200', '99900')
      : `${payload} `;
    setPayload(tampered);
    setBusy(true);
    try {
      const res = await verifyDualKeyWebhookSignature(
        credential.activeSecret,
        credential.stagedSecret,
        tampered,
        signatureHeader,
        dualWindowOpen
      );
      setVerification(res);
    } finally {
      setBusy(false);
    }
  };

  return (
    <section
      aria-label="WebCrypto HMAC-SHA256 Observatory"
      className="panel-surface rounded-[14px] p-5 flex flex-col gap-3.5"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h3 className="font-display text-lg font-medium text-[#ECE7DC]">
            WebCrypto HMAC-SHA256 observatory
          </h3>
          <p className="text-xs text-[#A59F93]">
            Constant-time SubtleCrypto verification bound to {credential.name}
          </p>
        </div>

        <div className="flex items-center gap-1 rounded-[8px] border border-[rgba(236,231,220,0.08)] bg-[#181D26] p-1 text-xs">
          {(['stripe-v1', 'github-sha256'] as const).map((fmt) => (
            <button
              key={fmt}
              type="button"
              onClick={() => {
                setFormat(fmt);
                void runSignAndVerify(signingSlot, payload, fmt);
              }}
              className={`rounded-[6px] px-2.5 py-1 font-mono-tabular transition-colors cursor-pointer ${
                format === fmt
                  ? 'bg-[#C89B3C] text-[#090B0E] font-medium'
                  : 'text-[#A59F93] hover:text-[#ECE7DC]'
              }`}
            >
              {fmt === 'stripe-v1' ? 't=,v1=' : 'sha256='}
            </button>
          ))}
        </div>
      </div>

      {/* Signing slot selector when a staged candidate exists */}
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
        <span className="text-[#A59F93]">Signing key slot</span>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => {
              setSigningSlot('primary');
              void runSignAndVerify('primary');
            }}
            className={`rounded-[8px] border px-2.5 py-1 font-mono-tabular transition-colors cursor-pointer ${
              signingSlot === 'primary'
                ? 'border-[#C89B3C]/60 bg-[#C89B3C]/12 text-[#ECE7DC]'
                : 'border-[rgba(236,231,220,0.08)] text-[#A59F93] hover:text-[#ECE7DC]'
            }`}
          >
            Primary v{credential.version}
          </button>
          <button
            type="button"
            disabled={!canUseStaged}
            onClick={() => {
              setSigningSlot('staged');
              void runSignAndVerify('staged');
            }}
            className={`rounded-[8px] border px-2.5 py-1 font-mono-tabular transition-colors ${
              !canUseStaged
                ? 'border-[rgba(236,231,220,0.06)] text-[#6E6A61] cursor-not-allowed'
                : signingSlot === 'staged'
                  ? 'border-[#34D399]/60 bg-[#34D399]/12 text-[#34D399] cursor-pointer'
                  : 'border-[rgba(236,231,220,0.08)] text-[#A59F93] hover:text-[#ECE7DC] cursor-pointer'
            }`}
          >
            Staged v{credential.version + 1}
          </button>
        </div>
      </div>

      {/* Payload input */}
      <div className="flex flex-col gap-1.5">
        <label htmlFor="hmac-payload" className="text-xs text-[#A59F93]">
          Webhook payload body
        </label>
        <textarea
          id="hmac-payload"
          rows={2}
          value={payload}
          onChange={(e) => setPayload(e.target.value)}
          className="w-full rounded-[8px] border border-[rgba(236,231,220,0.08)] bg-[#090B0E] px-3 py-2 font-mono-tabular text-xs text-[#ECE7DC] focus:border-[#C89B3C]/60 focus:outline-none"
        />
      </div>

      {/* Signature header input */}
      <div className="flex flex-col gap-1.5">
        <label htmlFor="hmac-signature" className="text-xs text-[#A59F93]">
          Signature header
        </label>
        <input
          id="hmac-signature"
          type="text"
          value={signatureHeader}
          onChange={(e) => setSignatureHeader(e.target.value)}
          className="w-full rounded-[8px] border border-[rgba(236,231,220,0.08)] bg-[#090B0E] px-3 py-2 font-mono-tabular text-xs text-[#ECE7DC] focus:border-[#C89B3C]/60 focus:outline-none"
        />
      </div>

      {/* Action buttons */}
      <div className="flex flex-wrap items-center gap-2">
        <button
          type="button"
          disabled={busy}
          onClick={() => void runSignAndVerify(signingSlot)}
          className="inline-flex items-center gap-1.5 rounded-[8px] bg-[#ECE7DC] px-3 py-1.5 text-xs font-medium text-[#090B0E] hover:bg-[#FFFFFF] transition-colors cursor-pointer"
        >
          <FileSignature className="w-4 h-4" strokeWidth={1.5} />
          <span>Sign payload</span>
        </button>
        <button
          type="button"
          disabled={busy}
          onClick={() => void handleManualVerify()}
          className="inline-flex items-center gap-1.5 rounded-[8px] border border-[rgba(200,155,60,0.4)] bg-[#181D26] px-3 py-1.5 text-xs font-medium text-[#ECE7DC] hover:border-[#C89B3C] transition-colors cursor-pointer"
        >
          <Check className="w-4 h-4 text-[#C89B3C]" strokeWidth={1.5} />
          <span>Verify signature</span>
        </button>
        <button
          type="button"
          disabled={busy}
          onClick={() => void handleTamperPayload()}
          className="inline-flex items-center gap-1.5 rounded-[8px] border border-[rgba(236,231,220,0.1)] px-3 py-1.5 text-xs font-medium text-[#A59F93] hover:text-[#ECE7DC] transition-colors cursor-pointer"
        >
          <Zap className="w-4 h-4" strokeWidth={1.5} />
          <span>Tamper payload</span>
        </button>
      </div>

      {/* Verification Readout */}
      {verification && (
        <div
          className={`rounded-[10px] border p-3 text-xs flex flex-col gap-1.5 ${
            verification.valid
              ? 'border-[#34D399]/35 bg-[#34D399]/8'
              : 'border-[#F87171]/35 bg-[#F87171]/8'
          }`}
        >
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 font-medium">
              {verification.valid ? (
                <>
                  <ShieldCheck className="w-4 h-4 text-[#34D399]" strokeWidth={1.5} />
                  <span className="text-[#34D399]">
                    Verified via {verification.matchedSlot === 'staged' ? 'staged dual-key' : 'primary key'}
                  </span>
                </>
              ) : (
                <>
                  <ShieldX className="w-4 h-4 text-[#F87171]" strokeWidth={1.5} />
                  <span className="text-[#F87171]">Rejected — signature mismatch</span>
                </>
              )}
            </div>
            <span className="font-mono-tabular text-[#A59F93]">
              Dual window: {verification.dualKeyWindowOpen ? 'open' : 'closed'}
            </span>
          </div>
          <div className="font-mono-tabular text-[11px] text-[#A59F93] truncate">
            Expected primary: {verification.primaryResult.expectedHex || 'n/a'}
          </div>
        </div>
      )}
    </section>
  );
}
