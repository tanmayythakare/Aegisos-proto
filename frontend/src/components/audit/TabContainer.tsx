import React, { useState } from 'react';
import { motion } from 'framer-motion';
import { Key, Database } from 'lucide-react';
import { IAMCredentialsTable } from './IAMCredentialsTable';
import { AuditLedgerViewer } from './AuditLedgerViewer';
import { IAMKey, LedgerBlock } from '../../types/aegis';

interface TabContainerProps {
  keys: IAMKey[];
  blocks: LedgerBlock[];
}

export const TabContainer: React.FC<TabContainerProps> = ({ keys, blocks }) => {
  const [activeTab, setActiveTab] = useState<'iam' | 'ledger'>('iam');

  return (
    <div className="bg-white border border-slate-200/90 rounded-2xl p-5 shadow-xs flex flex-col space-y-4">
      {/* Sliding Tab Header */}
      <div className="flex items-center space-x-1 p-1 bg-slate-100 rounded-xl border border-slate-200">
        <button
          onClick={() => setActiveTab('iam')}
          className={`flex-1 flex items-center justify-center space-x-2 py-2 px-3 rounded-lg text-xs font-mono font-medium transition-colors relative ${
            activeTab === 'iam' ? 'text-slate-900 font-semibold' : 'text-slate-500 hover:text-slate-800'
          }`}
        >
          {activeTab === 'iam' && (
            <motion.div
              layoutId="active-tab-pill"
              className="absolute inset-0 bg-white border border-slate-200 rounded-lg shadow-xs"
              transition={{ type: 'spring', stiffness: 400, damping: 30 }}
            />
          )}
          <span className="relative z-10 flex items-center space-x-2">
            <Key className="w-3.5 h-3.5 text-blue-600" />
            <span>IAM Credentials ({keys?.length || 0})</span>
          </span>
        </button>

        <button
          onClick={() => setActiveTab('ledger')}
          className={`flex-1 flex items-center justify-center space-x-2 py-2 px-3 rounded-lg text-xs font-mono font-medium transition-colors relative ${
            activeTab === 'ledger' ? 'text-slate-900 font-semibold' : 'text-slate-500 hover:text-slate-800'
          }`}
        >
          {activeTab === 'ledger' && (
            <motion.div
              layoutId="active-tab-pill"
              className="absolute inset-0 bg-white border border-slate-200 rounded-lg shadow-xs"
              transition={{ type: 'spring', stiffness: 400, damping: 30 }}
            />
          )}
          <span className="relative z-10 flex items-center space-x-2">
            <Database className="w-3.5 h-3.5 text-emerald-600" />
            <span>Audit Ledger ({blocks?.length || 0})</span>
          </span>
        </button>
      </div>

      {/* Tab Panels */}
      <div>
        {activeTab === 'iam' ? (
          <IAMCredentialsTable keys={keys} />
        ) : (
          <AuditLedgerViewer blocks={blocks} />
        )}
      </div>
    </div>
  );
};
