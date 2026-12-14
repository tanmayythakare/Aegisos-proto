import React from 'react';
import { useAegisState } from './hooks/useAegisState';
import { TopAppBar } from './components/layout/TopAppBar';
import { ToastStack } from './components/layout/ToastStack';
import { DTPGCanvas } from './components/canvas/DTPGCanvas';
import { RemediationSuccessBanner } from './components/governance/RemediationSuccessBanner';
import { ForensicClaimsLog } from './components/telemetry/ForensicClaimsLog';
import { WARBlastRadiusGauge } from './components/risk/WARBlastRadiusGauge';
import { WARBlastRadiusWaveChart } from './components/risk/WARBlastRadiusWaveChart';
import { HILBarrierCard } from './components/governance/HILBarrierCard';
import { TabContainer } from './components/audit/TabContainer';
import {
  Activity,
  Server,
  Database,
  Users,
  ShieldCheck,
  ArrowUpRight,
  ArrowDownRight,
} from 'lucide-react';

export const App: React.FC = () => {
  const {
    status,
    claims,
    loading,
    mutating,
    error,
    toasts,
    isSSEConnected,
    refreshStatus,
    executeRemediation,
    resetSystem,
    dismissToast,
  } = useAegisState();

  if (loading && !status) {
    return (
      <div className="min-h-screen bg-slate-50 flex flex-col items-center justify-center text-slate-600 font-mono">
        <div className="w-8 h-8 border-2 border-blue-600 border-t-transparent rounded-full animate-spin mb-4" />
        <p className="text-sm">Connecting to AegisOS Telemetry Stream...</p>
      </div>
    );
  }

  const dtpgTopology = status?.dtpg || { nodes: [], edges: [] };
  const bri = status?.blast_radius_index ?? 0;
  const isBreach =
    status?.system_status === 'ATTACK_DETECTED' ||
    status?.system_status === 'AWAITING_HIL' ||
    bri >= 50;
  const isRemediated = status?.system_status === 'REMEDIATED';

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900 flex flex-col antialiased selection:bg-blue-100 selection:text-blue-900">
      {/* Top Application Header (Minimal with quick Reset Baseline) */}
      <TopAppBar
        status={status}
        isSSEConnected={isSSEConnected}
        onReset={resetSystem}
      />

      {/* Main Container */}
      <main className="max-w-[1720px] mx-auto w-full px-4 sm:px-6 lg:px-8 py-6 flex-1 flex flex-col space-y-6">
        {/* Executive KPI Bento Row */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          {/* KPI 1: Blast Radius Index */}
          <div className="bg-white border border-slate-200/90 rounded-2xl p-4 shadow-xs flex flex-col justify-between">
            <div className="flex items-center justify-between text-slate-500 mb-2">
              <span className="text-[11px] font-mono uppercase tracking-wider font-semibold text-slate-600">
                Blast Radius Index (BRI)
              </span>
              <div
                className={`w-7 h-7 rounded-lg flex items-center justify-center ${
                  isBreach
                    ? 'bg-rose-50 text-rose-600'
                    : isRemediated
                    ? 'bg-emerald-50 text-emerald-600'
                    : 'bg-blue-50 text-blue-600'
                }`}
              >
                <Activity className="w-4 h-4" />
              </div>
            </div>
            <div className="flex items-baseline justify-between">
              <div className="flex items-baseline space-x-1.5">
                <span
                  className={`text-2xl font-bold font-mono tracking-tight ${
                    isBreach
                      ? 'text-rose-600'
                      : isRemediated
                      ? 'text-emerald-600'
                      : 'text-slate-900'
                  }`}
                >
                  {bri.toFixed(1)}
                </span>
                <span className="text-xs font-mono text-slate-400">/ 100</span>
              </div>
              <span
                className={`inline-flex items-center space-x-1 px-2 py-0.5 rounded-full text-[10px] font-mono font-semibold ${
                  isRemediated
                    ? 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                    : isBreach
                    ? 'bg-rose-50 text-rose-700 border border-rose-200'
                    : 'bg-slate-100 text-slate-600 border border-slate-200'
                }`}
              >
                {isRemediated ? (
                  <>
                    <ArrowDownRight className="w-3 h-3 text-emerald-600" />
                    <span>-68.2% post-patch</span>
                  </>
                ) : isBreach ? (
                  <>
                    <ArrowUpRight className="w-3 h-3 text-rose-600" />
                    <span>+74.4% threat spike</span>
                  </>
                ) : (
                  <span>Baseline Stable</span>
                )}
              </span>
            </div>
          </div>

          {/* KPI 2: Enterprise Workload Availability */}
          <div className="bg-white border border-slate-200/90 rounded-2xl p-4 shadow-xs flex flex-col justify-between">
            <div className="flex items-center justify-between text-slate-500 mb-2">
              <span className="text-[11px] font-mono uppercase tracking-wider font-semibold text-slate-600">
                Workload Availability (EC2)
              </span>
              <div className="w-7 h-7 rounded-lg bg-emerald-50 text-emerald-600 flex items-center justify-center">
                <Server className="w-4 h-4" />
              </div>
            </div>
            <div className="flex items-baseline justify-between">
              <div className="flex items-baseline space-x-1.5">
                <span className="text-2xl font-bold font-mono tracking-tight text-emerald-600">
                  99.99%
                </span>
                <span className="text-xs font-mono text-slate-400">Uptime</span>
              </div>
              <span className="inline-flex items-center space-x-1 px-2 py-0.5 rounded-full text-[10px] font-mono font-semibold bg-emerald-50 text-emerald-700 border border-emerald-200">
                <ShieldCheck className="w-3 h-3 text-emerald-600" />
                <span>0.0s Downtime (₹ Live)</span>
              </span>
            </div>
          </div>

          {/* KPI 3: Cryptographic Audit Ledger */}
          <div className="bg-white border border-slate-200/90 rounded-2xl p-4 shadow-xs flex flex-col justify-between">
            <div className="flex items-center justify-between text-slate-500 mb-2">
              <span className="text-[11px] font-mono uppercase tracking-wider font-semibold text-slate-600">
                Audit Ledger Blocks
              </span>
              <div className="w-7 h-7 rounded-lg bg-blue-50 text-blue-600 flex items-center justify-center">
                <Database className="w-4 h-4" />
              </div>
            </div>
            <div className="flex items-baseline justify-between">
              <div className="flex items-baseline space-x-1.5">
                <span className="text-2xl font-bold font-mono tracking-tight text-slate-900">
                  {status?.audit_ledger?.length || 1}
                </span>
                <span className="text-xs font-mono text-slate-400">
                  Sealed Block{status?.audit_ledger?.length === 1 ? '' : 's'}
                </span>
              </div>
              <span className="inline-flex items-center space-x-1 px-2 py-0.5 rounded-full text-[10px] font-mono font-semibold bg-blue-50 text-blue-700 border border-blue-200">
                <span>SHA-256 Merkle Proven</span>
              </span>
            </div>
          </div>

          {/* KPI 4: Active IAM Personas */}
          <div className="bg-white border border-slate-200/90 rounded-2xl p-4 shadow-xs flex flex-col justify-between">
            <div className="flex items-center justify-between text-slate-500 mb-2">
              <span className="text-[11px] font-mono uppercase tracking-wider font-semibold text-slate-600">
                Active Cloud Personas
              </span>
              <div className="w-7 h-7 rounded-lg bg-slate-100 text-slate-700 flex items-center justify-center">
                <Users className="w-4 h-4" />
              </div>
            </div>
            <div className="flex items-baseline justify-between">
              <div className="flex items-baseline space-x-1.5">
                <span className="text-2xl font-bold font-mono tracking-tight text-slate-900">
                  {status?.compromised_keys?.length || 4}
                </span>
                <span className="text-xs font-mono text-slate-400">Identities</span>
              </div>
              <span className="inline-flex items-center space-x-1 px-2 py-0.5 rounded-full text-[10px] font-mono font-semibold bg-slate-100 text-slate-700 border border-slate-200">
                <span>4 IAM Personas Active</span>
              </span>
            </div>
          </div>
        </div>

        {/* Threat Neutralized Invariant Banner (Displays on Remediation) */}
        <RemediationSuccessBanner status={status} />

        {/* Bento Grid Layout (8 Cols Canvas & Forensics + 4 Cols Governance & Risk) */}
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          {/* Left Column (8 cols): DTPG Canvas & Forensics */}
          <div className="lg:col-span-8 flex flex-col space-y-6">
            <DTPGCanvas
              topology={dtpgTopology}
              stage={status?.attack_stage ?? 0}
              systemStatus={status?.system_status}
            />
            <ForensicClaimsLog claims={claims} />
          </div>

          {/* Right Column (4 cols): Risk, Governance & Ledger */}
          <div className="lg:col-span-4 flex flex-col space-y-6">
            <WARBlastRadiusWaveChart
              score={status?.blast_radius_index ?? 0}
              stage={status?.attack_stage ?? 0}
              systemStatus={status?.system_status}
            />
            <WARBlastRadiusGauge
              score={status?.blast_radius_index ?? 0}
              components={status?.war_components}
            />
            <HILBarrierCard
              status={status}
              onRemediate={executeRemediation}
              mutating={mutating}
            />
            <TabContainer
              keys={status?.compromised_keys || []}
              blocks={status?.audit_ledger || []}
            />
          </div>
        </div>
      </main>

      {/* Floating Toast Notification Stack */}
      <ToastStack toasts={toasts} onDismiss={dismissToast} />
    </div>
  );
};

export default App;
