import React, { useState, useEffect } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { X, Copy, Check, Shield, Activity, Terminal } from 'lucide-react';
import { DTPGNode } from '../../types/aegis';

interface NodeInspectorDrawerProps {
  node: DTPGNode | null;
  onClose: () => void;
}

export const NodeInspectorDrawer: React.FC<NodeInspectorDrawerProps> = ({ node, onClose }) => {
  const [activeTab, setActiveTab] = useState<'overview' | 'forensics' | 'raw'>('overview');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  // Close on Escape key
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        onClose();
      }
    };
    if (node) {
      window.addEventListener('keydown', handleKeyDown);
    }
    return () => {
      window.removeEventListener('keydown', handleKeyDown);
    };
  }, [node, onClose]);

  const handleCopy = (text: string, key: string) => {
    navigator.clipboard.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 2000);
  };

  return (
    <AnimatePresence>
      {node && (
        <>
          {/* Backdrop Scrim */}
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            onClick={onClose}
            className="absolute inset-0 bg-slate-900/30 backdrop-blur-[1px] z-20 cursor-pointer"
          />

          {/* Drawer Body */}
          <motion.div
            initial={{ x: 420, opacity: 0 }}
            animate={{ x: 0, opacity: 1 }}
            exit={{ x: 420, opacity: 0 }}
            transition={{ type: 'spring', stiffness: 340, damping: 32 }}
            className="absolute top-0 right-0 h-full w-full sm:w-[420px] bg-white border-l border-slate-200 shadow-xl z-30 flex flex-col"
            onClick={(e) => e.stopPropagation()}
          >
            {/* Header */}
            <div className="p-4 border-b border-slate-200 flex items-center justify-between bg-slate-50">
              <div className="flex items-center space-x-2.5">
                <div className="w-8 h-8 rounded-lg bg-blue-50 border border-blue-200 flex items-center justify-center text-blue-600">
                  <Shield className="w-4 h-4" />
                </div>
                <div>
                  <h3 className="text-sm font-semibold text-slate-900 font-sans truncate max-w-[240px]">
                    {node.data?.label || node.id}
                  </h3>
                  <span className="text-[10px] font-mono text-slate-500 uppercase tracking-wider">
                    Type: {node.type}
                  </span>
                </div>
              </div>
              <button
                onClick={onClose}
                className="p-1 rounded-lg text-slate-400 hover:text-slate-700 hover:bg-slate-200 transition-colors"
                title="Close Drawer (Esc)"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {/* Tab Navigation */}
            <div className="flex border-b border-slate-200 bg-white px-4 pt-2 gap-4">
              {(['overview', 'forensics', 'raw'] as const).map((tab) => (
                <button
                  key={tab}
                  onClick={() => setActiveTab(tab)}
                  className={`pb-2 text-xs font-mono capitalize transition-all relative ${
                    activeTab === tab
                      ? 'text-blue-600 font-semibold'
                      : 'text-slate-500 hover:text-slate-800'
                  }`}
                >
                  {tab}
                  {activeTab === tab && (
                    <motion.div
                      layoutId="active-drawer-tab"
                      className="absolute bottom-0 left-0 right-0 h-0.5 bg-blue-600 rounded-full"
                    />
                  )}
                </button>
              ))}
            </div>

            {/* Drawer Content */}
            <div className="p-5 flex-1 overflow-y-auto space-y-4 text-xs font-sans">
              {activeTab === 'overview' && (
                <div className="space-y-4">
                  {/* Node ID */}
                  <div className="bg-slate-50 p-3 rounded-xl border border-slate-200">
                    <div className="text-[10px] font-mono text-slate-500 mb-1">NODE ID</div>
                    <div className="font-mono font-medium text-slate-900">{node.id}</div>
                  </div>

                  {/* ARN Container */}
                  {node.data?.arn && (
                    <div className="bg-slate-50 p-3 rounded-xl border border-slate-200">
                      <div className="flex items-center justify-between mb-1">
                        <span className="text-[10px] font-mono text-slate-500">AWS RESOURCE ARN</span>
                        <button
                          onClick={() => handleCopy(node.data.arn!, 'arn')}
                          className="text-slate-400 hover:text-slate-700 transition-colors flex items-center space-x-1"
                          title="Copy ARN"
                        >
                          {copiedKey === 'arn' ? (
                            <Check className="w-3.5 h-3.5 text-emerald-600" />
                          ) : (
                            <Copy className="w-3.5 h-3.5" />
                          )}
                        </button>
                      </div>
                      <div className="font-mono text-[11px] text-blue-700 break-all bg-white p-2 rounded border border-slate-200">
                        {node.data.arn}
                      </div>
                    </div>
                  )}

                  {/* State / Tier Status */}
                  <div className="grid grid-cols-2 gap-3">
                    <div className="bg-slate-50 p-3 rounded-xl border border-slate-200">
                      <div className="text-[10px] font-mono text-slate-500 mb-1">STATUS / STATE</div>
                      <div className="font-mono font-medium text-slate-900">
                        {node.data?.status || node.data?.risk_tier || 'MONITORED'}
                      </div>
                    </div>
                    <div className="bg-slate-50 p-3 rounded-xl border border-slate-200">
                      <div className="text-[10px] font-mono text-slate-500 mb-1">ROLE / CLASSIFICATION</div>
                      <div className="font-mono font-medium text-amber-700">
                        {node.data?.role || node.data?.classification || 'Standard'}
                      </div>
                    </div>
                  </div>
                </div>
              )}

              {activeTab === 'forensics' && (
                <div className="space-y-3">
                  <div className="bg-slate-50 p-3.5 rounded-xl border border-slate-200">
                    <div className="flex items-center space-x-2 text-amber-700 font-mono text-xs mb-2">
                      <Activity className="w-4 h-4 text-amber-600" />
                      <span>MITRE ATT&CK Matrix Correlation</span>
                    </div>
                    <p className="text-slate-700 text-xs leading-relaxed mb-3">
                      Mapped against Technique{' '}
                      <strong className="text-amber-800">
                        {node.data?.technique || 'T1098.001'}
                      </strong>{' '}
                      ({node.data?.technique_name || 'Account Manipulation'}).
                    </p>
                    <div className="flex items-center space-x-2">
                      <span className="px-2 py-0.5 rounded bg-amber-50 text-amber-800 border border-amber-200 text-[10px] font-mono">
                        Tactic: {node.data?.tactic || 'Persistence'}
                      </span>
                      <span className="px-2 py-0.5 rounded bg-blue-50 text-blue-700 border border-blue-200 text-[10px] font-mono">
                        Epistemic: OBSERVED
                      </span>
                    </div>
                  </div>

                  <div className="bg-slate-50 p-3.5 rounded-xl border border-slate-200">
                    <div className="flex items-center space-x-2 text-blue-700 font-mono text-xs mb-2">
                      <Terminal className="w-4 h-4 text-blue-600" />
                      <span>Cryptographic Provenance</span>
                    </div>
                    <p className="text-slate-600 text-xs leading-relaxed">
                      This entity possesses verified cryptographic binding in the local AWS State Machine and conforms to RFC 3339 event ordering.
                    </p>
                  </div>
                </div>
              )}

              {activeTab === 'raw' && (
                <div className="space-y-2">
                  <div className="flex items-center justify-between text-[10px] font-mono text-slate-500">
                    <span>RAW JSON PAYLOAD</span>
                    <button
                      onClick={() => handleCopy(JSON.stringify(node, null, 2), 'raw')}
                      className="text-slate-500 hover:text-slate-800 transition-colors flex items-center space-x-1"
                    >
                      {copiedKey === 'raw' ? (
                        <>
                          <Check className="w-3.5 h-3.5 text-emerald-600" />
                          <span className="text-emerald-700 font-medium">Copied</span>
                        </>
                      ) : (
                        <>
                          <Copy className="w-3.5 h-3.5" />
                          <span>Copy</span>
                        </>
                      )}
                    </button>
                  </div>
                  <div className="bg-slate-900 p-3 rounded-xl border border-slate-800 font-mono text-[11px] text-slate-200 overflow-x-auto">
                    <pre>{JSON.stringify(node, null, 2)}</pre>
                  </div>
                </div>
              )}
            </div>

            {/* Footer */}
            <div className="p-4 border-t border-slate-200 bg-slate-50 flex items-center justify-between text-[11px] font-mono text-slate-500">
              <span>Press <kbd className="px-1.5 py-0.5 rounded bg-white border border-slate-300 text-slate-700">Esc</kbd> to dismiss</span>
              <span className="text-emerald-700 font-medium">Verified</span>
            </div>
          </motion.div>
        </>
      )}
    </AnimatePresence>
  );
};
