import React, { useState } from 'react';
import { Database, Link, Copy, Check, ShieldCheck, ChevronDown, ChevronUp } from 'lucide-react';
import { LedgerBlock } from '../../types/aegis';

interface AuditLedgerViewerProps {
  blocks: LedgerBlock[];
}

export const AuditLedgerViewer: React.FC<AuditLedgerViewerProps> = ({ blocks }) => {
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [expandedIndex, setExpandedIndex] = useState<number | null>(null);

  const handleCopy = (hash: string, keyId: string) => {
    navigator.clipboard.writeText(hash);
    setCopiedKey(keyId);
    setTimeout(() => setCopiedKey(null), 2000);
  };

  const toggleExpand = (idx: number) => {
    setExpandedIndex((prev) => (prev === idx ? null : idx));
  };

  return (
    <div className="flex flex-col space-y-3">
      <div className="flex items-center justify-between">
        <span className="text-[11px] font-mono text-slate-500">
          Chained Preimage Blocks: <strong className="text-slate-900">{blocks?.length || 0}</strong>
        </span>
        <span className="text-[10px] font-mono text-emerald-700 flex items-center space-x-1 font-semibold">
          <ShieldCheck className="w-3.5 h-3.5 text-emerald-600" />
          <span>SHA-256 Canonical Binding</span>
        </span>
      </div>

      <div className="space-y-3 max-h-[360px] overflow-y-auto pr-1">
        {blocks && blocks.length > 0 ? (
          blocks.map((block) => {
            const isExpanded = expandedIndex === block.index;

            return (
              <div
                key={block.index}
                className="bg-slate-50 border border-slate-200 rounded-xl p-3.5 flex flex-col space-y-2.5 relative group hover:border-slate-300 transition-colors"
              >
                {/* Block Header */}
                <div
                  className="flex items-center justify-between cursor-pointer"
                  onClick={() => toggleExpand(block.index)}
                >
                  <div className="flex items-center space-x-2">
                    <div className="w-6 h-6 rounded-md bg-blue-50 border border-blue-200 flex items-center justify-center text-blue-700 text-xs font-mono font-bold">
                      #{block.index}
                    </div>
                    <span className="text-xs font-mono font-semibold text-slate-900">
                      {block.action || 'GenesisBlock'}
                    </span>
                  </div>
                  <div className="flex items-center space-x-2">
                    <span className="text-[10px] font-mono text-slate-500">
                      {block.timestamp}
                    </span>
                    <button
                      onClick={(e) => {
                        e.stopPropagation();
                        toggleExpand(block.index);
                      }}
                      className="p-1 rounded text-slate-400 hover:text-slate-700 hover:bg-slate-200/50"
                      title={isExpanded ? 'Collapse Preimage Details' : 'Expand All 10 Preimage Fields'}
                    >
                      {isExpanded ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
                    </button>
                  </div>
                </div>

                {/* Operator Identity */}
                <div className="text-[10px] font-mono text-slate-500 truncate">
                  Operator: <span className="text-slate-800 font-medium">{block.operator_arn}</span>
                </div>

                {/* Primary Hashes Card */}
                <div className="bg-white rounded-lg p-2.5 border border-slate-200 space-y-1.5 font-mono text-[10px] shadow-xs">
                  {/* Block Hash */}
                  <div className="flex items-center justify-between">
                    <span className="text-slate-500">BLOCK HASH:</span>
                    <div className="flex items-center space-x-1.5">
                      <span className="text-emerald-700 font-semibold truncate max-w-[190px]">
                        {block.block_hash}
                      </span>
                      <button
                        onClick={() => handleCopy(block.block_hash, `b-${block.index}`)}
                        className="text-slate-400 hover:text-slate-700 transition-colors"
                        title="Copy Block Hash"
                      >
                        {copiedKey === `b-${block.index}` ? (
                          <Check className="w-3.5 h-3.5 text-emerald-600" />
                        ) : (
                          <Copy className="w-3.5 h-3.5" />
                        )}
                      </button>
                    </div>
                  </div>

                  {/* Previous Hash */}
                  <div className="flex items-center justify-between text-slate-500">
                    <span className="text-slate-500">PREV HASH:</span>
                    <div className="flex items-center space-x-1.5">
                      <span className="truncate max-w-[190px] text-slate-600">
                        {block.previous_hash}
                      </span>
                      <button
                        onClick={() => handleCopy(block.previous_hash, `p-${block.index}`)}
                        className="text-slate-400 hover:text-slate-700 transition-colors"
                        title="Copy Previous Hash"
                      >
                        {copiedKey === `p-${block.index}` ? (
                          <Check className="w-3.5 h-3.5 text-emerald-600" />
                        ) : (
                          <Copy className="w-3.5 h-3.5" />
                        )}
                      </button>
                    </div>
                  </div>
                </div>

                {/* Expandable 10-Field Preimage Accordion */}
                {isExpanded && (
                  <div className="bg-white rounded-lg p-3 border border-slate-200 space-y-2 font-mono text-[10px] shadow-xs animate-fadeIn">
                    <div className="text-[10px] font-semibold text-blue-700 mb-1 border-b border-slate-100 pb-1">
                      10-FIELD CANONICAL PREIMAGE SPECIFICATION
                    </div>

                    <div className="grid grid-cols-1 gap-1.5 text-slate-700">
                      <div>
                        <span className="text-slate-500">1. Block Index:</span> {block.index}
                      </div>
                      <div>
                        <span className="text-slate-500">2. Timestamp:</span> {block.timestamp}
                      </div>
                      <div className="truncate">
                        <span className="text-slate-500">3. Operator ARN:</span> {block.operator_arn}
                      </div>
                      <div>
                        <span className="text-slate-500">4. Action:</span> {block.action}
                      </div>
                      <div className="flex items-center justify-between">
                        <span className="text-slate-500">5. Pre-State Hash:</span>
                        <span className="text-blue-700 truncate max-w-[160px] font-semibold">{block.pre_state_hash || 'N/A'}</span>
                      </div>
                      <div className="flex items-center justify-between">
                        <span className="text-slate-500">6. Post-State Hash:</span>
                        <span className="text-emerald-700 truncate max-w-[160px] font-semibold">{block.post_state_hash || 'N/A'}</span>
                      </div>
                      <div className="flex items-center justify-between">
                        <span className="text-slate-500">7. Proposal Hash:</span>
                        <span className="text-amber-800 truncate max-w-[160px] font-semibold">{block.proposal_hash || 'N/A'}</span>
                      </div>
                      <div>
                        <span className="text-slate-500">8. Verification Status:</span>{' '}
                        <span className="text-emerald-700 font-semibold">{block.verification_status || 'VERIFIED'}</span>
                      </div>
                      <div className="flex items-center justify-between">
                        <span className="text-slate-500">9. Previous Hash:</span>
                        <span className="text-slate-600 truncate max-w-[160px]">{block.previous_hash}</span>
                      </div>
                      <div className="flex items-center justify-between">
                        <span className="text-slate-500">10. Block Digest:</span>
                        <span className="text-emerald-700 truncate max-w-[160px] font-semibold">{block.block_hash}</span>
                      </div>
                    </div>
                  </div>
                )}

                {/* Footer Status */}
                <div className="flex items-center justify-between pt-1 text-[10px] font-mono text-slate-500">
                  <span className="flex items-center space-x-1 text-slate-500">
                    <Link className="w-3 h-3 text-slate-400" />
                    <span>Chained Preimage Binding</span>
                  </span>
                  <span className="text-emerald-700 font-semibold">
                    STATUS: {block.verification_status || 'VERIFIED'}
                  </span>
                </div>
              </div>
            );
          })
        ) : (
          <div className="py-8 flex flex-col items-center justify-center text-center text-slate-500 bg-slate-50 rounded-xl border border-dashed border-slate-200">
            <Database className="w-6 h-6 mb-2 text-slate-400" />
            <p className="text-xs font-sans">No audit blocks committed yet.</p>
            <p className="text-[10px] font-mono text-slate-400 mt-0.5">
              Approved remediations commit immutable 10-field preimage blocks here.
            </p>
          </div>
        )}
      </div>
    </div>
  );
};
