import React, { useState } from 'react';
import { Key, Search, CheckCircle2, AlertCircle, Copy, Check } from 'lucide-react';
import { IAMKey } from '../../types/aegis';

interface IAMCredentialsTableProps {
  keys: IAMKey[];
}

export const IAMCredentialsTable: React.FC<IAMCredentialsTableProps> = ({ keys }) => {
  const [searchTerm, setSearchTerm] = useState<string>('');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const handleCopy = (keyId: string) => {
    navigator.clipboard.writeText(keyId);
    setCopiedKey(keyId);
    setTimeout(() => setCopiedKey(null), 2000);
  };

  const filteredKeys = (keys || []).filter(
    (k) =>
      k.AccessKeyId.toLowerCase().includes(searchTerm.toLowerCase()) ||
      k.UserName.toLowerCase().includes(searchTerm.toLowerCase())
  );

  return (
    <div className="flex flex-col space-y-3">
      {/* Search Bar */}
      <div className="relative">
        <Search className="w-4 h-4 absolute left-3 top-2.5 text-slate-400" />
        <input
          type="text"
          placeholder="Filter by AccessKeyId or IAM user..."
          value={searchTerm}
          onChange={(e) => setSearchTerm(e.target.value)}
          className="w-full bg-slate-50 border border-slate-200 rounded-xl pl-9 pr-3 py-2 text-xs font-mono text-slate-800 placeholder:text-slate-400 focus:outline-none focus:border-blue-500"
        />
      </div>

      {/* Table */}
      <div className="border border-slate-200 rounded-xl overflow-hidden bg-white shadow-xs">
        <table className="w-full text-left text-xs font-sans">
          <thead className="bg-slate-50 border-b border-slate-200 text-[10px] font-mono text-slate-500 uppercase tracking-wider">
            <tr>
              <th className="py-2.5 px-3">Access Key ID</th>
              <th className="py-2.5 px-3">IAM User</th>
              <th className="py-2.5 px-3">Created</th>
              <th className="py-2.5 px-3 text-right">Status</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100 font-mono text-xs">
            {filteredKeys.length > 0 ? (
              filteredKeys.map((key) => {
                const isActive = key.Status === 'Active';
                return (
                  <tr key={key.AccessKeyId} className="hover:bg-slate-50 transition-colors">
                    <td className="py-2.5 px-3 font-semibold text-blue-700">
                      <div className="flex items-center space-x-1.5">
                        <span>{key.AccessKeyId}</span>
                        <button
                          onClick={() => handleCopy(key.AccessKeyId)}
                          className="text-slate-400 hover:text-slate-700 transition-colors"
                          title="Copy Access Key ID"
                        >
                          {copiedKey === key.AccessKeyId ? (
                            <Check className="w-3 h-3 text-emerald-600" />
                          ) : (
                            <Copy className="w-3 h-3" />
                          )}
                        </button>
                      </div>
                    </td>
                    <td className="py-2.5 px-3 text-slate-800">
                      {key.UserName}
                    </td>
                    <td className="py-2.5 px-3 text-[11px] text-slate-500">
                      {key.CreateDate}
                    </td>
                    <td className="py-2.5 px-3 text-right">
                      <span
                        className={`inline-flex items-center space-x-1 px-2 py-0.5 rounded text-[10px] font-semibold ${
                          isActive
                            ? 'bg-rose-50 text-rose-700 border border-rose-200'
                            : 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                        }`}
                      >
                        {isActive ? (
                          <>
                            <AlertCircle className="w-3 h-3 text-rose-600" />
                            <span>Active</span>
                          </>
                        ) : (
                          <>
                            <CheckCircle2 className="w-3 h-3 text-emerald-600" />
                            <span>Inactive</span>
                          </>
                        )}
                      </span>
                    </td>
                  </tr>
                );
              })
            ) : (
              <tr>
                <td colSpan={4} className="py-6 text-center text-slate-400">
                  No IAM credentials match your search.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
};
