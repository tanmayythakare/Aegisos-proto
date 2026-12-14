import React from 'react';
import { ShieldAlert, CheckCircle, FileText } from 'lucide-react';
import { Claim } from '../../types/aegis';

interface ForensicClaimsLogProps {
  claims: Claim[];
}

export const ForensicClaimsLog: React.FC<ForensicClaimsLogProps> = ({ claims }) => {
  return (
    <div className="bg-white border border-slate-200/90 rounded-2xl p-5 shadow-xs">
      <div className="flex items-center justify-between mb-3">
        <div className="flex items-center space-x-2">
          <FileText className="w-4 h-4 text-blue-600" />
          <h3 className="text-xs font-mono font-semibold tracking-wider text-slate-900">
            EPISTEMIC FORENSIC CLAIMS & CITATIONS (AC4)
          </h3>
        </div>
        <span className="text-[10px] font-mono text-slate-500">
          Deterministic Citation Gating Engine
        </span>
      </div>

      {claims && claims.length > 0 ? (
        <div className="space-y-2.5 max-h-[190px] overflow-y-auto pr-1">
          {claims.map((claim, idx) => (
            <div
              key={claim.claim_id || idx}
              className="bg-slate-50 border border-slate-200 rounded-xl p-3 flex flex-col space-y-2"
            >
              <div className="flex items-center justify-between">
                <div className="flex items-center space-x-2">
                  <span
                    className={`text-[10px] font-mono px-2 py-0.5 rounded font-semibold ${
                      claim.epistemic_status === 'OBSERVED'
                        ? 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                        : 'bg-blue-50 text-blue-700 border border-blue-200'
                    }`}
                  >
                    {claim.epistemic_status}
                  </span>
                  <span className="text-xs font-mono font-semibold text-amber-700">
                    {claim.technique}
                  </span>
                </div>
                <div className="flex items-center space-x-1 text-[10px] font-mono text-emerald-700 font-medium">
                  <CheckCircle className="w-3.5 h-3.5 text-emerald-600" />
                  <span>Validated Non-LLM</span>
                </div>
              </div>

              <p className="text-xs text-slate-700 font-sans leading-relaxed">
                {claim.description}
              </p>

              <div className="flex flex-wrap items-center justify-between text-[10px] font-mono pt-1.5 border-t border-slate-200 text-slate-500 gap-1">
                <span className="truncate max-w-[280px]">Target: {claim.target_arn}</span>
                <span className="text-blue-700 font-medium">
                  Cited Events: {claim.cited_event_ids?.join(', ') || 'N/A'}
                </span>
              </div>
            </div>
          ))}
        </div>
      ) : (
        <div className="py-6 flex flex-col items-center justify-center text-center text-slate-500 bg-slate-50 rounded-xl border border-dashed border-slate-200">
          <ShieldAlert className="w-6 h-6 mb-2 text-slate-400" />
          <p className="text-xs font-sans text-slate-700">No forensic claims generated yet.</p>
          <p className="text-[10px] font-mono text-slate-400 mt-0.5">
            Trigger an AWS CLI attack simulation to evaluate telemetry.
          </p>
        </div>
      )}
    </div>
  );
};
