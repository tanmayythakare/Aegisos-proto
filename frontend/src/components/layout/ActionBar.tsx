import React, { useState } from 'react';
import {
  RotateCcw,
  RefreshCw,
  Zap,
  AlertTriangle,
  Terminal,
  Copy,
  Check,
  ChevronDown,
  ChevronUp,
  UserCheck,
  Layers,
} from 'lucide-react';

interface ActionBarProps {
  onTriggerAttack: (
    userName: string,
    stage: number,
    useCli: boolean,
    injectPrompt: boolean
  ) => Promise<any>;
  onResetSystem: () => Promise<any>;
  onRefreshStatus: () => Promise<any>;
  mutating: boolean;
  systemStatus?: string;
}

export const ActionBar: React.FC<ActionBarProps> = ({
  onTriggerAttack,
  onResetSystem,
  onRefreshStatus,
  mutating,
  systemStatus,
}) => {
  const [selectedPersona, setSelectedPersona] = useState<string>('dev-lead');
  const [selectedStage, setSelectedStage] = useState<number>(4);
  const [injectPrompt, setInjectPrompt] = useState<boolean>(false);
  const [showCliSnippet, setShowCliSnippet] = useState<boolean>(true);
  const [copiedCli, setCopiedCli] = useState<boolean>(false);

  const isAttackActive =
    systemStatus === 'ATTACK_DETECTED' || systemStatus === 'AWAITING_HIL';

  // Dynamic CLI Command Generator based on persona and stage
  const getCliCommand = () => {
    switch (selectedStage) {
      case 1:
        return 'aws --endpoint-url=http://localhost:4566 s3 ls s3://company-prod-assets';
      case 2:
        return 'aws --endpoint-url=http://localhost:4566 sts get-caller-identity';
      case 3:
        return `aws --endpoint-url=http://localhost:4566 iam create-access-key --user-name ${selectedPersona}`;
      case 4:
      default:
        return `aws --endpoint-url=http://localhost:4566 iam create-access-key --user-name ${selectedPersona}`;
    }
  };

  const currentCliCommand = getCliCommand();

  const handleCopyCli = () => {
    navigator.clipboard.writeText(currentCliCommand);
    setCopiedCli(true);
    setTimeout(() => setCopiedCli(false), 2000);
  };

  return (
    <div className="w-full bg-white border border-slate-200/90 rounded-2xl p-4 flex flex-col space-y-3 shadow-xs">
      {/* Top Action Controls Row */}
      <div className="flex flex-col lg:flex-row items-stretch lg:items-center justify-between gap-4">
        {/* Left: Persona Selector & Stage Selector & Attack Button */}
        <div className="flex flex-wrap items-center gap-3">
          {/* Target Persona Dropdown */}
          <div className="flex items-center space-x-2 bg-slate-50 px-3 py-2 rounded-xl border border-slate-200">
            <UserCheck className="w-4 h-4 text-blue-600 shrink-0" />
            <span className="text-xs font-mono text-slate-500">Target IAM:</span>
            <select
              value={selectedPersona}
              onChange={(e) => setSelectedPersona(e.target.value)}
              disabled={mutating || isAttackActive}
              className="bg-transparent text-xs font-mono text-slate-800 font-semibold focus:outline-none cursor-pointer"
            >
              <option value="dev-lead" className="text-slate-800">
                dev-lead (Backend Engineer)
              </option>
              <option value="qa-tester" className="text-slate-800">
                qa-tester (QA Automation)
              </option>
              <option value="devops-admin" className="text-slate-800">
                devops-admin (Cloud Infra Lead)
              </option>
              <option value="compromised-dev" className="text-slate-800">
                compromised-dev (Legacy)
              </option>
            </select>
          </div>

          {/* Attack Stage Selector */}
          <div className="flex items-center space-x-2 bg-slate-50 px-3 py-2 rounded-xl border border-slate-200">
            <Layers className="w-4 h-4 text-amber-600 shrink-0" />
            <span className="text-xs font-mono text-slate-500">Stage:</span>
            <select
              value={selectedStage}
              onChange={(e) => setSelectedStage(Number(e.target.value))}
              disabled={mutating || isAttackActive}
              className="bg-transparent text-xs font-mono text-slate-800 font-semibold focus:outline-none cursor-pointer"
            >
              <option value={1} className="text-slate-800">
                Stage 1: Pre-Attack Asset Access (0 BRI)
              </option>
              <option value={2} className="text-slate-800">
                Stage 2: Reconnaissance (10 BRI)
              </option>
              <option value={3} className="text-slate-800">
                Stage 3: Privilege Escalation (35 BRI)
              </option>
              <option value={4} className="text-slate-800">
                Stage 4: Critical Breach & HIL Gate (72 BRI)
              </option>
            </select>
          </div>

          {/* Trigger Attack Button */}
          <button
            onClick={() =>
              onTriggerAttack(selectedPersona, selectedStage, true, injectPrompt)
            }
            disabled={mutating || isAttackActive}
            className={`flex items-center space-x-2 px-4 py-2.5 rounded-xl text-xs font-mono font-semibold transition-all duration-150 ${
              isAttackActive
                ? 'bg-slate-100 text-slate-400 cursor-not-allowed border border-slate-200'
                : 'bg-rose-600 hover:bg-rose-700 text-white shadow-xs hover:shadow active:scale-[0.98]'
            }`}
          >
            <Zap className="w-4 h-4 text-white" />
            <span>
              {selectedStage === 4
                ? 'Trigger Full Threat Injection'
                : `Execute Stage ${selectedStage}`}
            </span>
          </button>

          {/* Prompt Injection Checkbox */}
          <label className="flex items-center space-x-2 text-xs font-sans text-slate-600 cursor-pointer select-none bg-slate-50 px-3 py-2 rounded-xl border border-slate-200 hover:bg-slate-100 transition-colors">
            <input
              type="checkbox"
              checked={injectPrompt}
              onChange={(e) => setInjectPrompt(e.target.checked)}
              disabled={mutating || isAttackActive}
              className="rounded border-slate-300 text-blue-600 focus:ring-0 focus:ring-offset-0 cursor-pointer"
            />
            <span className="flex items-center space-x-1.5 font-medium">
              <AlertTriangle className="w-3.5 h-3.5 text-amber-500" />
              <span>IsolateGPT Watchdog Test</span>
            </span>
          </label>
        </div>

        {/* Right: Reset & Refresh Actions */}
        <div className="flex items-center space-x-2 justify-end">
          <button
            onClick={() => setShowCliSnippet((prev) => !prev)}
            className="flex items-center space-x-1.5 px-3 py-2 rounded-xl text-xs font-mono bg-slate-100 hover:bg-slate-200 text-slate-700 border border-slate-200 transition-colors"
            title="Toggle Live CLI Snippet"
          >
            <Terminal className="w-3.5 h-3.5 text-blue-600" />
            <span className="hidden sm:inline">CLI Command</span>
            {showCliSnippet ? (
              <ChevronUp className="w-3.5 h-3.5" />
            ) : (
              <ChevronDown className="w-3.5 h-3.5" />
            )}
          </button>

          <button
            onClick={onRefreshStatus}
            disabled={mutating}
            className="flex items-center space-x-1.5 px-3 py-2 rounded-xl text-xs font-mono bg-slate-100 hover:bg-slate-200 text-slate-700 border border-slate-200 transition-colors"
            title="Refresh Telemetry"
          >
            <RefreshCw
              className={`w-3.5 h-3.5 ${mutating ? 'animate-spin' : ''}`}
            />
            <span className="hidden sm:inline">Refresh</span>
          </button>

          <button
            onClick={onResetSystem}
            disabled={mutating}
            className="flex items-center space-x-1.5 px-3.5 py-2 rounded-xl text-xs font-mono bg-slate-100 hover:bg-slate-200 text-slate-700 border border-slate-200 transition-colors"
            title="Reset Environment Baseline"
          >
            <RotateCcw className="w-3.5 h-3.5 text-slate-500" />
            <span>Reset Baseline</span>
          </button>
        </div>
      </div>

      {/* Collapsible Live CLI Command Helper Strip */}
      {showCliSnippet && (
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-2.5 flex items-center justify-between text-xs font-mono text-slate-200">
          <div className="flex items-center space-x-2 min-w-0 pr-2">
            <span className="text-emerald-400 font-bold select-none">$</span>
            <span className="text-slate-200 truncate select-all">
              {currentCliCommand}
            </span>
          </div>
          <button
            onClick={handleCopyCli}
            className="flex items-center space-x-1.5 px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 text-[11px] shrink-0 transition-colors border border-slate-700"
            title="Copy AWS CLI command to clipboard"
          >
            {copiedCli ? (
              <>
                <Check className="w-3.5 h-3.5 text-emerald-400" />
                <span className="text-emerald-400 font-medium">Copied</span>
              </>
            ) : (
              <>
                <Copy className="w-3.5 h-3.5" />
                <span>Copy Command</span>
              </>
            )}
          </button>
        </div>
      )}
    </div>
  );
};
