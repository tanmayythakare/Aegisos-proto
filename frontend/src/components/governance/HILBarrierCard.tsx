import React, { useState } from 'react';
import { Lock, CheckCircle2, Shield, AlertTriangle, XCircle } from 'lucide-react';
import { SystemStatus } from '../../types/aegis';

interface HILBarrierCardProps {
  status: SystemStatus | null;
  onRemediate: (operatorId: string, token: string, operatorRole: string) => Promise<any>;
  mutating: boolean;
}

export const HILBarrierCard: React.FC<HILBarrierCardProps> = ({
  status,
  onRemediate,
  mutating,
}) => {
  const [operatorId, setOperatorId] = useState<string>('secops-lead@enterprise.cloud');
  const [operatorRole, setOperatorRole] = useState<string>('SecOps Lead');
  const [token, setToken] = useState<string>('APPROVED');
  const [inlineError, setInlineError] = useState<string | null>(null);

  const isAwaiting = status?.system_status === 'AWAITING_HIL';
  const isRemediated = status?.system_status === 'REMEDIATED';

  const handleApprove = async () => {
    setInlineError(null);
    try {
      await onRemediate(operatorId, token, operatorRole);
    } catch (err: any) {
      setInlineError(err.message || 'Authorization rejected by HIL barrier.');
    }
  };

  const handleReject = async () => {
    setInlineError(null);
    try {
      await onRemediate(operatorId, 'REJECTED', operatorRole);
    } catch (err: any) {
      setInlineError('Remediation proposal explicitly rejected by operator.');
    }
  };

  return (
    <div className="bg-white border border-slate-200/90 rounded-2xl p-5 shadow-xs flex flex-col justify-between">
      <div>
        {/* Header */}
        <div className="flex items-center justify-between mb-3">
          <div className="flex items-center space-x-2">
            <div className="w-8 h-8 rounded-lg bg-blue-50 border border-blue-200 flex items-center justify-center text-blue-600">
              <Shield className="w-4 h-4" />
            </div>
            <div>
              <h3 className="text-xs font-mono font-semibold tracking-wider text-slate-800">
                HIL GOVERNANCE BARRIER
              </h3>
              <span className="text-[10px] text-slate-500 font-sans">
                Capability-Gated Cloud Mutation Barrier
              </span>
            </div>
          </div>
          <span
            className={`text-[10px] font-mono px-2 py-0.5 rounded border ${
              isAwaiting
                ? 'bg-amber-50 text-amber-800 border-amber-200 font-semibold'
                : isRemediated
                ? 'bg-emerald-50 text-emerald-700 border-emerald-200 font-semibold'
                : 'bg-slate-100 text-slate-600 border border-slate-200'
            }`}
          >
            {status?.system_status || 'IDLE'}
          </span>
        </div>

        {/* Form Inputs */}
        <div className="space-y-3 my-3">
          {/* Operator ID */}
          <div>
            <label className="block text-[10px] font-mono text-slate-500 mb-1">
              OPERATOR ID / EMAIL
            </label>
            <input
              type="text"
              value={operatorId}
              onChange={(e) => {
                setOperatorId(e.target.value);
                setInlineError(null);
              }}
              disabled={!isAwaiting || mutating}
              className="w-full bg-slate-50 border border-slate-200 rounded-lg px-3 py-1.5 text-xs font-mono text-slate-800 focus:outline-none focus:border-blue-500 disabled:opacity-50"
            />
          </div>

          {/* Operator Role Selector */}
          <div>
            <label className="block text-[10px] font-mono text-slate-500 mb-1">
              OPERATOR ROLE (RBAC)
            </label>
            <select
              value={operatorRole}
              onChange={(e) => {
                setOperatorRole(e.target.value);
                setInlineError(null);
              }}
              disabled={!isAwaiting || mutating}
              className="w-full bg-slate-50 border border-slate-200 rounded-lg px-3 py-1.5 text-xs font-mono text-slate-800 focus:outline-none focus:border-blue-500 disabled:opacity-50 cursor-pointer"
            >
              <option value="SecOps Lead">SecOps Lead (Authorized)</option>
              <option value="Cloud Security Admin">Cloud Security Admin (Authorized)</option>
              <option value="Incident Commander">Incident Commander (Authorized)</option>
              <option value="Principal Architect">Principal Architect (Authorized)</option>
              <option value="Intern">Intern (Unauthorized - Testing Gate)</option>
            </select>
          </div>

          {/* Authorization Token */}
          <div>
            <label className="block text-[10px] font-mono text-slate-500 mb-1">
              AUTHORIZATION TOKEN
            </label>
            <input
              type="text"
              value={token}
              onChange={(e) => {
                setToken(e.target.value);
                setInlineError(null);
              }}
              disabled={!isAwaiting || mutating}
              className="w-full bg-slate-50 border border-slate-200 rounded-lg px-3 py-1.5 text-xs font-mono text-slate-800 focus:outline-none focus:border-blue-500 disabled:opacity-50"
            />
          </div>
        </div>

        {/* Inline Policy Alerts */}
        {operatorRole === 'Intern' && isAwaiting && (
          <div className="flex items-center space-x-1.5 p-2 rounded-lg bg-rose-50 border border-rose-200 text-[10px] font-mono text-rose-700 mb-3">
            <AlertTriangle className="w-3.5 h-3.5 shrink-0 text-rose-600" />
            <span>Policy Warning: Role 'Intern' will be blocked by M6 capability gate.</span>
          </div>
        )}

        {inlineError && (
          <div className="flex items-start space-x-1.5 p-2.5 rounded-lg bg-rose-50 border border-rose-200 text-[10px] font-mono text-rose-700 mb-3 leading-relaxed">
            <XCircle className="w-3.5 h-3.5 shrink-0 text-rose-600 mt-0.5" />
            <span>{inlineError}</span>
          </div>
        )}
      </div>

      {/* Action Buttons: Dual Actions for Approval vs Rejection */}
      <div className="flex items-center space-x-2 pt-2">
        <button
          onClick={handleApprove}
          disabled={!isAwaiting || mutating}
          className={`flex-1 py-2.5 px-3 rounded-xl text-xs font-mono font-semibold flex items-center justify-center space-x-2 transition-all duration-150 ${
            isAwaiting
              ? 'bg-emerald-600 hover:bg-emerald-700 text-white shadow-xs active:scale-[0.99] cursor-pointer'
              : isRemediated
              ? 'bg-emerald-50 text-emerald-700 border border-emerald-200 cursor-default'
              : 'bg-slate-100 text-slate-400 border border-slate-200 cursor-not-allowed'
          }`}
        >
          {isAwaiting ? (
            <>
              <Lock className="w-4 h-4" />
              <span>APPROVE & REMEDIATE</span>
            </>
          ) : isRemediated ? (
            <>
              <CheckCircle2 className="w-4 h-4 text-emerald-600" />
              <span>MUTATION VERIFIED</span>
            </>
          ) : (
            <span>WAITING FOR BREACH</span>
          )}
        </button>

        {isAwaiting && (
          <button
            onClick={handleReject}
            disabled={mutating}
            className="py-2.5 px-3 rounded-xl text-xs font-mono font-semibold bg-rose-50 hover:bg-rose-100 text-rose-700 border border-rose-200 transition-colors"
            title="Reject Proposal (Test Gate Rejection)"
          >
            REJECT
          </button>
        )}
      </div>
    </div>
  );
};
