import React, { memo, useState } from 'react';
import { Handle, Position } from '@xyflow/react';
import { User, ShieldAlert, ShieldCheck, Copy, Check } from 'lucide-react';
import { DTPGNodeData } from '../../../types/aegis';

export const IdentityNode = memo(
  ({ data, selected }: { data: DTPGNodeData; selected?: boolean }) => {
    const isCritical = data.risk_tier === 'CRITICAL';
    const isContained = data.risk_tier === 'CONTAINED';
    const [copied, setCopied] = useState(false);

    const handleCopy = (e: React.MouseEvent) => {
      e.stopPropagation();
      if (data.arn) {
        navigator.clipboard.writeText(data.arn);
        setCopied(true);
        setTimeout(() => setCopied(false), 2000);
      }
    };

    return (
      <div
        className={`w-[280px] min-h-[160px] rounded-2xl border-2 transition-all duration-200 bg-white shadow-xs overflow-hidden relative flex flex-col justify-between ${
          selected
            ? 'ring-2 ring-blue-500 ring-offset-2 scale-[1.02] shadow-sm'
            : 'hover:border-slate-300'
        } ${
          isCritical
            ? 'border-rose-400'
            : isContained
            ? 'border-emerald-400'
            : 'border-slate-200'
        }`}
      >
        {/* Top Accent Solid Line */}
        <div
          className={`h-1.5 w-full ${
            isCritical
              ? 'bg-rose-500'
              : isContained
              ? 'bg-emerald-500'
              : 'bg-blue-600'
          }`}
        />

        <div className="p-4 flex flex-col justify-between flex-1 space-y-3">
          {/* Header Row: Stage Pill & Status Icon */}
          <div className="flex items-center justify-between gap-2">
            <span className="inline-flex items-center space-x-1.5 text-[10px] font-mono tracking-wider font-semibold uppercase px-2 py-0.5 rounded-full bg-blue-50 text-blue-700 border border-blue-200">
              <span className="w-1.5 h-1.5 rounded-full bg-blue-600" />
              <span>01 THREAT ACTOR</span>
            </span>

            {isCritical ? (
              <span className="flex items-center space-x-1 text-[10px] font-mono font-semibold text-rose-700 bg-rose-50 px-2 py-0.5 rounded-full border border-rose-200">
                <ShieldAlert className="w-3.5 h-3.5 text-rose-600" />
                <span>COMPROMISED</span>
              </span>
            ) : isContained ? (
              <span className="flex items-center space-x-1 text-[10px] font-mono font-semibold text-emerald-700 bg-emerald-50 px-2 py-0.5 rounded-full border border-emerald-200">
                <ShieldCheck className="w-3.5 h-3.5 text-emerald-600" />
                <span>CONTAINED</span>
              </span>
            ) : null}
          </div>

          {/* Identity Name Row */}
          <div className="flex items-center space-x-2.5">
            <div
              className={`w-8 h-8 rounded-xl flex items-center justify-center shrink-0 border ${
                isCritical
                  ? 'bg-rose-50 text-rose-600 border-rose-200'
                  : isContained
                  ? 'bg-emerald-50 text-emerald-600 border-emerald-200'
                  : 'bg-blue-50 text-blue-600 border-blue-200'
              }`}
            >
              <User className="w-4 h-4" />
            </div>
            <div className="min-w-0">
              <h4 className="text-sm font-semibold text-slate-900 font-sans truncate tracking-tight">
                {data.label || 'compromised-dev'}
              </h4>
              <p className="text-[11px] text-slate-500 font-sans">
                {data.role || 'Software Engineer'}
              </p>
            </div>
          </div>

          {/* Middle Details: Monospace ARN Box with Copy */}
          <div className="bg-slate-50 p-2.5 rounded-xl border border-slate-200/90 flex items-center justify-between gap-2">
            <div className="min-w-0">
              <div className="text-[9px] font-mono text-slate-500 uppercase">IAM PRINCIPAL</div>
              <div
                className="text-[10px] font-mono text-slate-800 truncate"
                title={data.arn}
              >
                {data.arn || 'arn:aws:iam::user/compromised-dev'}
              </div>
            </div>
            <button
              onClick={handleCopy}
              className="p-1 rounded text-slate-400 hover:text-slate-700 hover:bg-slate-200/50 transition-colors shrink-0"
              title="Copy IAM Principal ARN"
            >
              {copied ? <Check className="w-3.5 h-3.5 text-emerald-600" /> : <Copy className="w-3.5 h-3.5" />}
            </button>
          </div>

          {/* Footer Metadata */}
          <div className="flex items-center justify-between text-[10px] font-mono pt-1 border-t border-slate-100">
            <span className="text-slate-500">Tier: {data.risk_tier || 'NORMAL'}</span>
            <span
              className={`font-semibold ${
                isCritical
                  ? 'text-rose-600'
                  : isContained
                  ? 'text-emerald-600'
                  : 'text-blue-600'
              }`}
            >
              BRI: {data.risk_score ?? 0}
            </span>
          </div>
        </div>

        <Handle
          type="source"
          position={Position.Right}
          className="!w-3 !h-3 !border-2 !border-white !bg-blue-600 !rounded-full shadow-xs"
        />
      </div>
    );
  }
);
IdentityNode.displayName = 'IdentityNode';
