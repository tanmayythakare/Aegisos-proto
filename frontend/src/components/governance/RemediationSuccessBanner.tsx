import React from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { ShieldCheck, Check, Database, Lock } from 'lucide-react';
import { SystemStatus } from '../../types/aegis';

interface RemediationSuccessBannerProps {
  status: SystemStatus | null;
}

export const RemediationSuccessBanner: React.FC<RemediationSuccessBannerProps> = ({ status }) => {
  const isRemediated = status?.system_status === 'REMEDIATED';

  return (
    <AnimatePresence>
      {isRemediated && (
        <motion.div
          initial={{ opacity: 0, y: -12 }}
          animate={{ opacity: 1, y: 0 }}
          exit={{ opacity: 0, y: -12 }}
          transition={{ type: 'spring', stiffness: 350, damping: 28 }}
          className="w-full bg-emerald-50 border border-emerald-200 rounded-2xl p-4 shadow-xs flex flex-col md:flex-row items-center justify-between gap-4 mb-4"
        >
          {/* Left Title & Status */}
          <div className="flex items-center space-x-3">
            <div className="w-10 h-10 rounded-xl bg-white border border-emerald-200 flex items-center justify-center text-emerald-600 shrink-0 shadow-xs">
              <ShieldCheck className="w-6 h-6" />
            </div>
            <div>
              <div className="flex items-center space-x-2">
                <h3 className="text-sm font-semibold text-slate-900 font-sans">
                  Autonomous Threat Neutralized
                </h3>
                <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-emerald-100 text-emerald-800 border border-emerald-200 font-semibold">
                  M6 VERIFIED
                </span>
              </div>
              <p className="text-xs text-slate-600 font-sans mt-0.5">
                Compromised IAM Access Key transitioned from <span className="text-rose-600 font-mono font-medium">Active</span> to <span className="text-emerald-700 font-mono font-semibold">Inactive</span> in Floci. Workload 100% online.
              </p>
            </div>
          </div>

          {/* Right Epistemic & Cryptographic Badges */}
          <div className="flex flex-wrap items-center gap-2">
            <div className="flex items-center space-x-1.5 px-2.5 py-1 rounded-lg bg-white border border-emerald-200 text-[11px] font-mono text-emerald-800 shadow-xs">
              <Check className="w-3.5 h-3.5 text-emerald-600" />
              <span>AC4 Claim Validated</span>
            </div>
            <div className="flex items-center space-x-1.5 px-2.5 py-1 rounded-lg bg-white border border-emerald-200 text-[11px] font-mono text-emerald-800 shadow-xs">
              <Lock className="w-3.5 h-3.5 text-emerald-600" />
              <span>HIL Gated</span>
            </div>
            <div className="flex items-center space-x-1.5 px-2.5 py-1 rounded-lg bg-white border border-emerald-200 text-[11px] font-mono text-emerald-800 shadow-xs">
              <Database className="w-3.5 h-3.5 text-emerald-600" />
              <span>SHA-256 Ledger Appended</span>
            </div>
          </div>
        </motion.div>
      )}
    </AnimatePresence>
  );
};
