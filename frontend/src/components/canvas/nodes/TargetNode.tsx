import React, { memo, useState } from 'react';
import { Handle, Position } from '@xyflow/react';
import { Database, ShieldAlert, ShieldCheck, Copy, Check } from 'lucide-react';
import { DTPGNodeData } from '../../../types/aegis';

export const TargetNode = memo(
  ({ data, selected }: { data: DTPGNodeData; selected?: boolean }) => {
    const isExposed = data.status === 'THREAT_EXPOSED';
    const isProtected = data.status === 'PROTECTED' || data.status === 'SAFE';
    const [copied, setCopied] = useState(false);

    const handleCopy = (e: React.MouseEvent) => {
      e.stopPropagation();
      const textToCopy = data.arn || data.label || 'aegis-confidential-customer-vault';
      navigator.clipboard.writeText(textToCopy);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    };

    return (
      <div
        className={`w-[280px] min-h-[160px] rounded-2xl border-2 transition-all duration-200 bg-white shadow-xs overflow-hidden relative flex flex-col justify-between ${
          selected
            ? 'ring-2 ring-blue-500 ring-offset-2 scale-[1.02] shadow-sm'
            : 'hover:border-slate-300'
        } ${
          isExposed
            ? 'border-rose-400'
            : 'border-emerald-400'
        }`}
      >
        {/* Top Accent Solid Line */}
        <div
          className={`h-1.5 w-full ${
            isExposed
              ? 'bg-rose-500'
              : 'bg-emerald-500'
          }`}
        />

        <Handle
          type="target"
          position={Position.Left}
          className="!w-3 !h-3 !border-2 !border-white !bg-blue-600 !rounded-full shadow-xs"
        />

        <div className="p-4 flex flex-col justify-between flex-1 space-y-3">
          {/* Header Row: Stage Pill & Safe/Threat Pill */}
          <div className="flex items-center justify-between gap-2">
            <span className="inline-flex items-center space-x-1.5 text-[10px] font-mono tracking-wider font-semibold uppercase px-2 py-0.5 rounded-full bg-slate-100 text-slate-700 border border-slate-200">
              <span className={`w-1.5 h-1.5 rounded-full ${isExposed ? 'bg-rose-500' : 'bg-emerald-500'}`} />
              <span>04 IMPACTED TARGET</span>
            </span>

            {isExposed ? (
              <span className="flex items-center space-x-1 text-[10px] font-mono font-semibold text-rose-700 bg-rose-50 px-2 py-0.5 rounded-full border border-rose-200">
                <ShieldAlert className="w-3.5 h-3.5 text-rose-600" />
                <span>EXPOSED</span>
              </span>
            ) : (
              <span className="flex items-center space-x-1 text-[10px] font-mono font-semibold text-emerald-700 bg-emerald-50 px-2 py-0.5 rounded-full border border-emerald-200">
                <ShieldCheck className="w-3.5 h-3.5 text-emerald-600" />
                <span>SECURED</span>
              </span>
            )}
          </div>

          {/* Target Title Row */}
          <div className="flex items-center space-x-2.5">
            <div
              className={`w-8 h-8 rounded-xl flex items-center justify-center shrink-0 border ${
                isExposed
                  ? 'bg-rose-50 text-rose-600 border-rose-200'
                  : 'bg-emerald-50 text-emerald-600 border-emerald-200'
              }`}
            >
              <Database className="w-4 h-4" />
            </div>
            <div className="min-w-0">
              <h4 className="text-sm font-semibold text-slate-900 font-sans truncate tracking-tight">
                {data.type || 'S3Bucket'}
              </h4>
              <p className="text-[11px] text-slate-500 font-sans">
                Customer Confidential Store
              </p>
            </div>
          </div>

          {/* Middle Details: S3 Bucket Name Box with Copy */}
          <div className="bg-slate-50 p-2.5 rounded-xl border border-slate-200/90 flex items-center justify-between gap-2">
            <div className="min-w-0">
              <div className="text-[9px] font-mono text-slate-500 uppercase">S3 BUCKET VAULT</div>
              <div
                className="text-[10px] font-mono text-emerald-700 font-semibold truncate"
                title={data.arn || data.label}
              >
                customer-pii-vault
              </div>
            </div>
            <button
              onClick={handleCopy}
              className="p-1 rounded text-slate-400 hover:text-slate-700 hover:bg-slate-200/50 transition-colors shrink-0"
              title="Copy S3 Bucket ARN"
            >
              {copied ? <Check className="w-3.5 h-3.5 text-emerald-600" /> : <Copy className="w-3.5 h-3.5" />}
            </button>
          </div>

          {/* Footer Metadata */}
          <div className="flex items-center justify-between text-[10px] font-mono pt-1 border-t border-slate-100">
            <span className="text-slate-500">Security Invariant:</span>
            <span className="text-emerald-700 font-semibold font-sans">Zero Leakage</span>
          </div>
        </div>
      </div>
    );
  }
);
TargetNode.displayName = 'TargetNode';
