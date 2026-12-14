import React, { memo, useState } from 'react';
import { Handle, Position } from '@xyflow/react';
import { Key, Lock, Unlock, Copy, Check } from 'lucide-react';
import { DTPGNodeData } from '../../../types/aegis';

export const ResourceNode = memo(
  ({ data, selected }: { data: DTPGNodeData; selected?: boolean }) => {
    const isActive = data.status === 'Active';
    const isInactive = data.status === 'Inactive';
    const [copied, setCopied] = useState(false);

    const handleCopy = (e: React.MouseEvent) => {
      e.stopPropagation();
      if (data.label) {
        navigator.clipboard.writeText(data.label);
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
          isActive
            ? 'border-rose-400'
            : isInactive
            ? 'border-emerald-400'
            : 'border-slate-200'
        }`}
      >
        {/* Top Accent Solid Line */}
        <div
          className={`h-1.5 w-full ${
            isActive
              ? 'bg-rose-500'
              : isInactive
              ? 'bg-emerald-500'
              : 'bg-slate-300'
          }`}
        />

        <Handle
          type="target"
          position={Position.Left}
          className="!w-3 !h-3 !border-2 !border-white !bg-blue-600 !rounded-full shadow-xs"
        />

        <div className="p-4 flex flex-col justify-between flex-1 space-y-3">
          {/* Header Row: Stage Pill & Active/Inactive State */}
          <div className="flex items-center justify-between gap-2">
            <span className="inline-flex items-center space-x-1.5 text-[10px] font-mono tracking-wider font-semibold uppercase px-2 py-0.5 rounded-full bg-slate-100 text-slate-700 border border-slate-200">
              <span
                className={`w-1.5 h-1.5 rounded-full ${
                  isActive
                    ? 'bg-rose-500'
                    : isInactive
                    ? 'bg-emerald-500'
                    : 'bg-slate-400'
                }`}
              />
              <span>03 EXPLOITED ASSET</span>
            </span>

            {isActive ? (
              <span className="flex items-center space-x-1 text-[10px] font-mono font-semibold text-rose-700 bg-rose-50 px-2 py-0.5 rounded-full border border-rose-200">
                <Unlock className="w-3.5 h-3.5 text-rose-600" />
                <span>ACTIVE BREACH</span>
              </span>
            ) : isInactive ? (
              <span className="flex items-center space-x-1 text-[10px] font-mono font-bold text-emerald-800 bg-emerald-50 px-2.5 py-0.5 rounded-full border border-emerald-300">
                <Lock className="w-3.5 h-3.5 text-emerald-600" />
                <span>LOCKED OUT (REVOKED)</span>
              </span>
            ) : (
              <span className="text-[10px] font-mono text-slate-400">PENDING</span>
            )}
          </div>

          {/* Asset Title Row */}
          <div className="flex items-center space-x-2.5">
            <div
              className={`w-8 h-8 rounded-xl flex items-center justify-center shrink-0 border ${
                isActive
                  ? 'bg-rose-50 text-rose-600 border-rose-200'
                  : isInactive
                  ? 'bg-emerald-50 text-emerald-600 border-emerald-200'
                  : 'bg-slate-100 text-slate-700 border-slate-200'
              }`}
            >
              <Key className="w-4 h-4" />
            </div>
            <div className="min-w-0">
              <h4 className="text-sm font-semibold text-slate-900 font-sans truncate tracking-tight">
                {data.type || 'IAMAccessKey'}
              </h4>
              <p className="text-[11px] text-slate-500 font-sans">
                Floci Emulated AWS Credential
              </p>
            </div>
          </div>

          {/* Middle Details: AccessKey ID Box with Copy */}
          <div className="bg-slate-50 p-2.5 rounded-xl border border-slate-200/90 flex flex-col gap-1.5">
            <div className="flex items-center justify-between gap-2">
              <div className="min-w-0">
                <div className="text-[9px] font-mono text-slate-500 uppercase">ACCESS KEY ID</div>
                <div
                  className={`text-[11px] font-mono font-semibold truncate ${
                    isActive
                      ? 'text-rose-700'
                      : isInactive
                      ? 'text-slate-500 line-through'
                      : 'text-slate-800'
                  }`}
                >
                  {data.label || 'AKIACOMPROMISED123'}
                </div>
              </div>
              <button
                onClick={handleCopy}
                className="p-1 rounded text-slate-400 hover:text-slate-700 hover:bg-slate-200/50 transition-colors shrink-0"
                title="Copy Access Key ID"
              >
                {copied ? <Check className="w-3.5 h-3.5 text-emerald-600" /> : <Copy className="w-3.5 h-3.5" />}
              </button>
            </div>

            {/* Explicit Locked Out Pill */}
            {isInactive && (
              <div className="text-[9px] font-mono text-emerald-800 bg-emerald-100/70 border border-emerald-300 px-2 py-0.5 rounded-md flex items-center space-x-1 font-semibold">
                <span className="w-1.5 h-1.5 rounded-full bg-emerald-600 shrink-0" />
                <span>NOT IN USE • ZERO PRIVILEGES</span>
              </div>
            )}
          </div>

          {/* Footer Metadata */}
          <div className="flex items-center justify-between text-[10px] font-mono pt-1 border-t border-slate-100">
            <span className="text-slate-500">
              Status:{' '}
              <span
                className={`font-semibold ${
                  isActive
                    ? 'text-rose-600'
                    : isInactive
                    ? 'text-emerald-700 font-bold'
                    : 'text-slate-600'
                }`}
              >
                {isInactive ? 'Inactive (Revoked)' : data.status || 'Active'}
              </span>
            </span>
            <span className="text-slate-500 font-sans">Local Floci Port 4566</span>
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
ResourceNode.displayName = 'ResourceNode';
