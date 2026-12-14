import React, { memo } from 'react';
import { Handle, Position } from '@xyflow/react';
import { Crosshair, Flame } from 'lucide-react';
import { DTPGNodeData } from '../../../types/aegis';

export const ActionNode = memo(
  ({ data, selected }: { data: DTPGNodeData; selected?: boolean }) => {
    return (
      <div
        className={`w-[280px] min-h-[160px] rounded-2xl border-2 border-amber-300 transition-all duration-200 bg-white shadow-xs overflow-hidden relative flex flex-col justify-between ${
          selected
            ? 'ring-2 ring-amber-500 ring-offset-2 scale-[1.02] shadow-sm'
            : 'hover:border-amber-400'
        }`}
      >
        {/* Top Accent Solid Line */}
        <div className="h-1.5 w-full bg-amber-500" />

        <Handle
          type="target"
          position={Position.Left}
          className="!w-3 !h-3 !border-2 !border-white !bg-amber-500 !rounded-full shadow-xs"
        />

        <div className="p-4 flex flex-col justify-between flex-1 space-y-3">
          {/* Header Row: Stage Pill & MITRE Pill */}
          <div className="flex items-center justify-between gap-2">
            <span className="inline-flex items-center space-x-1.5 text-[10px] font-mono tracking-wider font-semibold uppercase px-2 py-0.5 rounded-full bg-amber-50 text-amber-800 border border-amber-200">
              <span className="w-1.5 h-1.5 rounded-full bg-amber-500" />
              <span>02 PERSISTENCE VECTOR</span>
            </span>

            <span className="flex items-center space-x-1 text-[10px] font-mono font-semibold text-amber-800 bg-amber-50 px-2 py-0.5 rounded-full border border-amber-200">
              <Flame className="w-3.5 h-3.5 text-amber-600" />
              <span>INJECTED</span>
            </span>
          </div>

          {/* Action Technique Name Row */}
          <div className="flex items-center space-x-2.5">
            <div className="w-8 h-8 rounded-xl bg-amber-50 text-amber-600 flex items-center justify-center shrink-0 border border-amber-200">
              <Crosshair className="w-4 h-4" />
            </div>
            <div className="min-w-0">
              <h4 className="text-sm font-semibold text-slate-900 font-sans truncate tracking-tight">
                {data.label || 'iam:CreateAccessKey'}
              </h4>
              <p className="text-[11px] text-slate-500 font-sans">
                AWS IAM Account Manipulation
              </p>
            </div>
          </div>

          {/* Middle Details: MITRE Matrix Box */}
          <div className="bg-slate-50 p-2.5 rounded-xl border border-slate-200/90 flex items-center justify-between gap-2">
            <div>
              <div className="text-[9px] font-mono text-slate-500 uppercase">MITRE TECHNIQUE</div>
              <div className="text-[11px] font-mono font-bold text-amber-700">
                {data.technique || 'T1098.001'}
              </div>
            </div>
            <span className="font-mono text-[10px] px-2 py-0.5 rounded bg-amber-50 text-amber-800 border border-amber-200 font-semibold">
              {data.tactic || 'Persistence'}
            </span>
          </div>

          {/* Footer Metadata */}
          <div className="flex items-center justify-between text-[10px] font-mono pt-1 border-t border-slate-100">
            <span className="text-slate-500">API: CreateAccessKey</span>
            <span className="text-amber-700 font-semibold">EXECUTED</span>
          </div>
        </div>

        <Handle
          type="source"
          position={Position.Right}
          className="!w-3 !h-3 !border-2 !border-white !bg-amber-500 !rounded-full shadow-xs"
        />
      </div>
    );
  }
);
ActionNode.displayName = 'ActionNode';
