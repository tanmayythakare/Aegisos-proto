import React from 'react';
import { Radio, Terminal, Server, ExternalLink, BookOpen, Globe, RotateCcw } from 'lucide-react';
import { SystemStatus } from '../../types/aegis';

interface TopAppBarProps {
  status: SystemStatus | null;
  isSSEConnected: boolean;
  onReset?: () => void;
}

export const TopAppBar: React.FC<TopAppBarProps> = ({
  status,
  isSSEConnected,
  onReset,
}) => {
  const getStatusBadge = () => {
    switch (status?.system_status) {
      case 'ATTACK_DETECTED':
      case 'AWAITING_HIL':
        return (
          <span className="h-8 flex items-center space-x-1.5 px-3 rounded-full text-xs font-semibold font-mono bg-rose-50 text-rose-700 border border-rose-200 whitespace-nowrap">
            <span className="w-2 h-2 rounded-full bg-rose-600 animate-ping shrink-0" />
            <span>BREACH DETECTED (AWAITING HIL)</span>
          </span>
        );
      case 'REMEDIATED':
        return (
          <span className="h-8 flex items-center space-x-1.5 px-3 rounded-full text-xs font-semibold font-mono bg-emerald-50 text-emerald-700 border border-emerald-200 whitespace-nowrap">
            <span className="w-2 h-2 rounded-full bg-emerald-600 shrink-0" />
            <span>THREAT CONTAINED & REMEDIATED</span>
          </span>
        );
      case 'IDLE':
      default:
        return (
          <span className="h-8 flex items-center space-x-1.5 px-3 rounded-full text-xs font-medium font-mono bg-slate-100 text-slate-700 border border-slate-200 whitespace-nowrap">
            <span className="w-2 h-2 rounded-full bg-emerald-600 shrink-0" />
            <span>BASELINE MONITORING (IDLE)</span>
          </span>
        );
    }
  };

  return (
    <header className="w-full bg-white border-b border-slate-200 sticky top-0 z-40 shadow-xs">
      <div className="max-w-[1720px] mx-auto px-4 sm:px-6 lg:px-8 h-16 flex items-center justify-between">
        {/* Brand & Wordmark (Ultra Minimal, Zero Logos, Zero Subtitles) */}
        <div className="flex items-center">
          <span className="text-base font-bold tracking-tight text-slate-900 font-sans">
            AegisOS
          </span>
        </div>

        {/* Live Status Indicators & Action Links (Uniform h-8 Height, Perfectly Aligned) */}
        <div className="flex items-center space-x-2.5">
          {/* Victim Business Application Browser Launcher */}
          <a
            href="/ec2-app"
            target="_blank"
            rel="noopener noreferrer"
            className="h-8 flex items-center space-x-1.5 px-3 rounded-xl bg-blue-50 hover:bg-blue-100 border border-blue-200 text-xs font-semibold text-blue-700 transition-colors whitespace-nowrap active:scale-95"
            title="Open Live EC2 Business Application in New Tab"
          >
            <Globe className="w-3.5 h-3.5 text-blue-600 shrink-0" />
            <span>Enterprise App (EC2)</span>
            <ExternalLink className="w-3 h-3 text-blue-400 shrink-0" />
          </a>

          {/* EC2 Health Badge (Single line) */}
          <div className="hidden xl:flex h-8 items-center space-x-1.5 px-3 rounded-xl bg-emerald-50 border border-emerald-200 text-xs font-mono text-emerald-800 whitespace-nowrap">
            <span className="w-2 h-2 rounded-full bg-emerald-600 animate-pulse shrink-0" />
            <span className="font-medium">EC2 Workload:</span>
            <span className="font-bold text-emerald-700">0s Downtime</span>
          </div>

          {/* Swagger /docs Link */}
          <a
            href="/docs"
            target="_blank"
            rel="noopener noreferrer"
            className="hidden lg:flex h-8 items-center space-x-1.5 px-3 rounded-xl bg-slate-50 hover:bg-slate-100 border border-slate-200 text-xs font-mono text-slate-600 hover:text-slate-900 transition-colors whitespace-nowrap"
            title="Open Interactive FastAPI Swagger Documentation"
          >
            <BookOpen className="w-3.5 h-3.5 text-blue-600 shrink-0" />
            <span>API Docs</span>
            <ExternalLink className="w-3 h-3 text-slate-400 shrink-0" />
          </a>

          {/* Floci AWS Port */}
          <div className="hidden sm:flex h-8 items-center space-x-1.5 px-3 rounded-xl bg-slate-50 border border-slate-200 text-xs font-mono text-slate-700 whitespace-nowrap">
            <Server className="w-3.5 h-3.5 text-slate-500 shrink-0" />
            <span>AWS :4566</span>
            <span className="h-1.5 w-1.5 rounded-full bg-emerald-500 shrink-0" />
          </div>

          {/* Watchdog Engine Pill */}
          <div className="hidden md:flex h-8 items-center space-x-1.5 px-2.5 rounded-xl bg-slate-50 border border-slate-200 text-xs font-mono text-slate-700 whitespace-nowrap">
            <Terminal className="w-3.5 h-3.5 text-blue-600 shrink-0" />
            <span className="text-slate-500">Watchdog</span>
            <span className="text-emerald-700 font-semibold">ACTIVE</span>
          </div>

          {/* Live SSE Stream Pulse */}
          <div className="hidden sm:flex h-8 items-center space-x-1.5 px-2.5 rounded-xl bg-slate-50 border border-slate-200 text-xs font-mono whitespace-nowrap">
            <Radio
              className={`w-3.5 h-3.5 shrink-0 ${
                isSSEConnected
                  ? 'text-emerald-600 animate-pulse'
                  : 'text-amber-500'
              }`}
            />
            <span className="text-slate-500">SSE</span>
            <span
              className={`font-semibold ${
                isSSEConnected ? 'text-emerald-700' : 'text-amber-600'
              }`}
            >
              {isSSEConnected ? 'LIVE' : 'RECONNECTING'}
            </span>
          </div>

          {/* Dynamic Status Pill */}
          {getStatusBadge()}

          {/* Quick Reset Baseline Button */}
          {onReset && (
            <button
              onClick={onReset}
              className="h-8 flex items-center space-x-1.5 px-3 rounded-xl bg-slate-100 hover:bg-slate-200 text-slate-700 border border-slate-200 text-xs font-mono transition-colors shadow-2xs whitespace-nowrap cursor-pointer active:scale-95"
              title="Reset Environment Baseline"
            >
              <RotateCcw className="w-3.5 h-3.5 text-slate-500 shrink-0" />
              <span>Reset Baseline</span>
            </button>
          )}
        </div>
      </div>
    </header>
  );
};
