import React, { useMemo } from 'react';
import { Activity, ShieldCheck } from 'lucide-react';

interface WARBlastRadiusWaveChartProps {
  score: number;
  stage?: number;
  systemStatus?: string;
}

export const WARBlastRadiusWaveChart: React.FC<WARBlastRadiusWaveChartProps> = ({
  score,
  stage = 0,
  systemStatus,
}) => {
  const isRemediated = systemStatus === 'REMEDIATED';
  const isAttackActive =
    stage >= 2 ||
    systemStatus === 'ATTACK_DETECTED' ||
    systemStatus === 'AWAITING_HIL' ||
    score > 0 ||
    isRemediated;

  // ViewBox: 0 0 960 250
  // Y-axis calibration:
  // 100 BRI -> y = 45
  // 75 BRI  -> y = 85
  // 50 BRI  -> y = 125
  // 25 BRI  -> y = 165
  // 0 BRI   -> y = 205 (Baseline)
  // Formula: y = 205 - (bri / 100) * 160

  // 1. State 1: Normal Baseline Wave (Undulating calm light-blue wave at ~12 BRI)
  const normalPathD =
    'M 50,185 C 90,178 130,192 170,185 C 210,178 250,192 290,185 C 330,178 370,192 410,185 C 450,178 490,192 530,185 C 570,178 610,192 650,185 C 690,178 730,192 770,185 C 810,178 850,192 890,185 C 910,182 925,185 930,185';
  const normalAreaD = `${normalPathD} L 930,205 L 50,205 Z`;

  // 2. Attack Milestone Peaks
  const attackPeaks = [
    {
      id: 'recon',
      stageIdx: 2,
      name: 'Reconnaissance',
      time: '10:14 AM',
      bri: 28,
      x: 210,
      y: 160, // 205 - (28/100)*160 = 160.2
      color: '#3b82f6',
    },
    {
      id: 'exec',
      stageIdx: 3,
      name: 'Execution',
      time: '10:20 AM',
      bri: 52,
      x: 380,
      y: 122, // 205 - (52/100)*160 = 121.8
      color: '#f59e0b',
    },
    {
      id: 'privesc',
      stageIdx: 4,
      name: 'Privilege Escalation',
      time: '10:26 AM',
      bri: 88,
      x: 570,
      y: 64, // 205 - (88/100)*160 = 64.2
      color: '#ef4444',
    },
    {
      id: 'lateral',
      stageIdx: 4,
      name: 'Lateral Movement',
      time: '10:33 AM',
      bri: 61,
      x: 740,
      y: 107, // 205 - (61/100)*160 = 107.4
      color: '#8b5cf6',
    },
    {
      id: 'exfil',
      stageIdx: 4,
      name: 'Exfiltration',
      time: '10:38 AM',
      bri: 72,
      x: 880,
      y: 90, // 205 - (72/100)*160 = 89.8
      color: '#f43f5e',
    },
  ];

  // Progressive attack curve generation: Rises strictly one-by-one per command
  const { attackPathD, attackAreaD, visiblePeaks } = useMemo(() => {
    if (!isAttackActive) {
      return { attackPathD: normalPathD, attackAreaD: normalAreaD, visiblePeaks: [] };
    }

    // Filter peaks based on active stage
    const peaks = attackPeaks.filter((p) => {
      if (isRemediated) return true;
      if (stage >= 4 || systemStatus === 'AWAITING_HIL') return true;
      if (stage === 3) return p.stageIdx <= 3;
      if (stage === 2) return p.stageIdx <= 2;
      return false;
    });

    // Command 1 (Stage 2: sts get-caller-identity) -> Only Peak 1 (Reconnaissance) rises
    if (stage === 2) {
      const pD =
        'M 50,185 C 110,185 160,160 210,160 C 260,160 310,185 380,185 L 930,185';
      return {
        attackPathD: pD,
        attackAreaD: `${pD} L 930,205 L 50,205 Z`,
        visiblePeaks: peaks,
      };
    }

    // Command 2 (Stage 3: iam create-access-key) -> Peak 1 + Peak 2 (Execution) rise
    if (stage === 3) {
      const pD =
        'M 50,185 C 110,185 160,160 210,160 C 260,160 320,122 380,122 C 440,122 500,185 570,185 L 930,185';
      return {
        attackPathD: pD,
        attackAreaD: `${pD} L 930,205 L 50,205 Z`,
        visiblePeaks: peaks,
      };
    }

    // Command 4 (Remediated: POST /api/remediate) -> Containment plunge down to 0 BRI in emerald green
    if (isRemediated) {
      const pD =
        'M 50,185 C 110,185 160,160 210,160 C 260,160 320,122 380,122 C 450,122 500,64 570,64 C 640,64 680,107 740,107 C 800,107 830,90 880,90 C 900,90 915,205 930,205';
      return {
        attackPathD: pD,
        attackAreaD: `${pD} L 930,205 L 50,205 Z`,
        visiblePeaks: peaks,
      };
    }

    // Command 3 (Stage 4: s3 ls customer-vault) -> Full critical multi-stage surge
    const pD =
      'M 50,185 C 110,185 160,160 210,160 C 260,160 320,122 380,122 C 450,122 500,64 570,64 C 640,64 680,107 740,107 C 800,107 830,90 880,90 C 905,90 920,140 930,150';
    return {
      attackPathD: pD,
      attackAreaD: `${pD} L 930,205 L 50,205 Z`,
      visiblePeaks: peaks,
    };
  }, [isAttackActive, stage, systemStatus, isRemediated]);

  return (
    <div className="bg-white border border-slate-200/90 rounded-2xl p-4 shadow-xs flex flex-col justify-between transition-all duration-300">
      {/* 1. Header: Clean Single-Line Header with Guaranteed Alignment & Zero Overlap */}
      <div className="flex items-center justify-between gap-3 mb-2.5">
        <div className="flex items-center space-x-2 min-w-0">
          <Activity
            className={`w-4 h-4 shrink-0 ${
              isAttackActive ? 'text-rose-600 animate-pulse' : 'text-blue-600'
            }`}
          />
          <span className="text-xs font-mono font-bold tracking-wider text-slate-800 truncate">
            REAL-TIME BLAST-RADIUS PROGRESSION
          </span>
        </div>

        {/* Grouped Status Badge & Live Indicator (Guaranteed Gap & Zero Collisions) */}
        <div className="flex items-center space-x-2 shrink-0">
          {/* Dynamic State Badge */}
          {isAttackActive ? (
            <span className="inline-flex items-center space-x-1.5 px-2.5 py-0.5 rounded-full text-[10px] font-mono font-semibold bg-rose-50 text-rose-600 border border-rose-200 whitespace-nowrap animate-pulse shrink-0">
              <span className="w-1.5 h-1.5 rounded-full bg-rose-500 shrink-0" />
              <span>ATTACK IN PROGRESS</span>
            </span>
          ) : isRemediated ? (
            <span className="inline-flex items-center space-x-1.5 px-2.5 py-0.5 rounded-full text-[10px] font-mono font-semibold bg-emerald-50 text-emerald-700 border border-emerald-200 whitespace-nowrap shrink-0">
              <ShieldCheck className="w-3 h-3 text-emerald-600 shrink-0" />
              <span>CONTAINED (0.0 BRI)</span>
            </span>
          ) : (
            <span className="inline-flex items-center space-x-1.5 px-2.5 py-0.5 rounded-full text-[10px] font-mono font-semibold bg-emerald-50 text-emerald-600 border border-emerald-200 whitespace-nowrap shrink-0">
              <span className="w-1.5 h-1.5 rounded-full bg-emerald-500 shrink-0" />
              <span>NORMAL</span>
            </span>
          )}

          {/* Minimalist Live Indicator */}
          <div className="flex items-center space-x-1 shrink-0 pl-1.5 border-l border-slate-200">
            <span className="w-1.5 h-1.5 rounded-full bg-emerald-500 animate-pulse shrink-0" />
            <span className="text-[11px] font-mono text-emerald-600 font-bold">LIVE</span>
          </div>
        </div>
      </div>

      {/* 2. Wave Canvas Area: Guaranteed high visibility with zero clipping */}
      <div className="w-full relative h-[190px] bg-white rounded-xl border border-slate-100 p-1 flex items-center justify-center overflow-hidden">
        <svg
          viewBox="0 0 960 250"
          className="w-full h-full"
          preserveAspectRatio="none"
        >
          <defs>
            {/* Normal State Area Gradient */}
            <linearGradient id="normalAreaGrad" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#38bdf8" stopOpacity="0.25" />
              <stop offset="70%" stopColor="#38bdf8" stopOpacity="0.05" />
              <stop offset="100%" stopColor="#38bdf8" stopOpacity="0" />
            </linearGradient>

            {/* Attack State Gradient Stroke */}
            <linearGradient id="attackStrokeGrad" x1="0" y1="0" x2="1" y2="0">
              <stop offset="0%" stopColor="#3b82f6" />
              <stop offset="24%" stopColor="#3b82f6" />
              <stop offset="40%" stopColor="#f59e0b" />
              <stop offset="60%" stopColor="#ef4444" />
              <stop offset="80%" stopColor="#8b5cf6" />
              <stop offset="100%" stopColor="#f43f5e" />
            </linearGradient>

            {/* Attack State Area Gradient */}
            <linearGradient id="attackAreaGrad" x1="0" y1="0" x2="1" y2="0">
              <stop offset="0%" stopColor="#3b82f6" stopOpacity="0.18" />
              <stop offset="24%" stopColor="#3b82f6" stopOpacity="0.18" />
              <stop offset="40%" stopColor="#f59e0b" stopOpacity="0.2" />
              <stop offset="60%" stopColor="#ef4444" stopOpacity="0.22" />
              <stop offset="80%" stopColor="#8b5cf6" stopOpacity="0.18" />
              <stop offset="100%" stopColor="#f43f5e" stopOpacity="0.2" />
            </linearGradient>

            {/* Remediated Emerald Stroke */}
            <linearGradient id="remediatedStrokeGrad" x1="0" y1="0" x2="1" y2="0">
              <stop offset="0%" stopColor="#3b82f6" />
              <stop offset="50%" stopColor="#ef4444" />
              <stop offset="85%" stopColor="#10b981" />
              <stop offset="100%" stopColor="#10b981" />
            </linearGradient>
          </defs>

          {/* Y-Axis Title (Rotated "BRI") */}
          <text
            x="-125"
            y="18"
            transform="rotate(-90)"
            textAnchor="middle"
            fill="#94a3b8"
            fontSize="10"
            fontFamily="monospace"
            fontWeight="bold"
            letterSpacing="1"
          >
            BRI
          </text>

          {/* Horizontal Reticle Grid Lines & Y-Axis Scale Ticks (0, 25, 50, 75, 100) */}
          {[
            { val: 100, y: 45 },
            { val: 75, y: 85 },
            { val: 50, y: 125 },
            { val: 25, y: 165 },
            { val: 0, y: 205 },
          ].map((tick) => (
            <g key={tick.val}>
              <text
                x="40"
                y={tick.y + 3.5}
                textAnchor="end"
                fill="#94a3b8"
                fontSize="11"
                fontFamily="monospace"
                fontWeight="500"
              >
                {tick.val}
              </text>
              <line
                x1="48"
                y1={tick.y}
                x2="930"
                y2={tick.y}
                stroke="#e2e8f0"
                strokeWidth="1"
                strokeDasharray={tick.val === 0 ? undefined : '3,3'}
              />
            </g>
          ))}

          {/* ================= STATE 1: NORMAL BASELINE FLOW ================= */}
          {!isAttackActive && (
            <>
              {/* Area Fill */}
              <path d={normalAreaD} fill="url(#normalAreaGrad)" />

              {/* Rolling Wave Line */}
              <path
                d={normalPathD}
                fill="none"
                stroke="#38bdf8"
                strokeWidth="2.5"
                strokeLinecap="round"
                className="transition-all duration-700 ease-out"
              />

              {/* Live Leading Telemetry Pulse Point (x=915, y=185) */}
              <g transform="translate(915, 185)">
                <circle cx="0" cy="0" r="9" fill="#38bdf8" opacity="0.3" className="animate-ping" />
                <circle cx="0" cy="0" r="4.5" fill="#38bdf8" stroke="#ffffff" strokeWidth="2" />
              </g>
            </>
          )}

          {/* ================= STATE 2: MULTI-STAGE ATTACK SPIKES ================= */}
          {isAttackActive && (
            <>
              {/* Area Fill Gradient */}
              <path d={attackAreaD} fill="url(#attackAreaGrad)" />

              {/* Multi-Color Gradient Attack Wave Line */}
              <path
                d={attackPathD}
                fill="none"
                stroke={isRemediated ? 'url(#remediatedStrokeGrad)' : 'url(#attackStrokeGrad)'}
                strokeWidth="3"
                strokeLinecap="round"
                strokeLinejoin="round"
                className="transition-all duration-700 ease-out"
              />

              {/* Pinned Telemetry Labels & Crest Dots above each Attack Peak */}
              {visiblePeaks.map((peak) => {
                const isHighest = peak.bri >= 80;
                return (
                  <g key={peak.id} className="transition-all duration-500">
                    {/* Glowing Crest Halo for highest peak */}
                    {isHighest && (
                      <circle
                        cx={peak.x}
                        cy={peak.y}
                        r="12"
                        fill={peak.color}
                        opacity="0.3"
                        className="animate-ping"
                      />
                    )}

                    {/* Solid Peak Dot */}
                    <circle
                      cx={peak.x}
                      cy={peak.y}
                      r="5.5"
                      fill={peak.color}
                      stroke="#ffffff"
                      strokeWidth="2.5"
                    />

                    {/* 3-Line Pinned Telemetry Label directly above peak */}
                    <g transform={`translate(${peak.x}, ${peak.y - 12})`}>
                      {/* Line 1: Stage Name */}
                      <text
                        x="0"
                        y="-24"
                        textAnchor="middle"
                        fill={peak.color}
                        fontSize="10"
                        fontFamily="monospace"
                        fontWeight="bold"
                      >
                        {peak.name}
                      </text>
                      {/* Line 2: Timestamp */}
                      <text
                        x="0"
                        y="-12"
                        textAnchor="middle"
                        fill="#64748b"
                        fontSize="9"
                        fontFamily="monospace"
                      >
                        {peak.time}
                      </text>
                      {/* Line 3: BRI Score */}
                      <text
                        x="0"
                        y="0"
                        textAnchor="middle"
                        fill={peak.color}
                        fontSize="10"
                        fontFamily="monospace"
                        fontWeight="bold"
                      >
                        BRI: {peak.bri}
                      </text>
                    </g>
                  </g>
                );
              })}
            </>
          )}

          {/* Vertical Time Ticks on X-Axis (10:10 .. 10:40) */}
          {[
            { label: '10:10', x: 50 },
            { label: '10:15', x: 210 },
            { label: '10:20', x: 380 },
            { label: '10:25', x: 570 },
            { label: '10:30', x: 740 },
            { label: '10:35', x: 880 },
            { label: '10:40', x: 930 },
          ].map((tick) => (
            <text
              key={tick.label}
              x={tick.x}
              y="226"
              textAnchor="middle"
              fill="#94a3b8"
              fontSize="10"
              fontFamily="monospace"
            >
              {tick.label}
            </text>
          ))}
        </svg>
      </div>

      {/* 3. Bottom Telemetry Legend: Clean 6 Legend Chips */}
      <div className="flex flex-wrap items-center justify-between gap-2 mt-2 pt-2 border-t border-slate-100 text-[11px] font-mono">
        <div className="flex items-center space-x-1">
          <span className="w-2 h-2 rounded-full bg-blue-500 shrink-0" />
          <span className="text-slate-600 font-medium">Normal</span>
        </div>
        <div className="flex items-center space-x-1">
          <span className="w-2 h-2 rounded-full bg-sky-500 shrink-0" />
          <span className="text-slate-600 font-medium">Recon</span>
        </div>
        <div className="flex items-center space-x-1">
          <span className="w-2 h-2 rounded-full bg-amber-500 shrink-0" />
          <span className="text-slate-600 font-medium">Execution</span>
        </div>
        <div className="flex items-center space-x-1">
          <span className="w-2 h-2 rounded-full bg-rose-600 shrink-0" />
          <span className="text-slate-600 font-medium">PrivEsc</span>
        </div>
        <div className="flex items-center space-x-1">
          <span className="w-2 h-2 rounded-full bg-purple-500 shrink-0" />
          <span className="text-slate-600 font-medium">Lateral</span>
        </div>
        <div className="flex items-center space-x-1">
          <span className="w-2 h-2 rounded-full bg-pink-500 shrink-0" />
          <span className="text-slate-600 font-medium">Exfiltration</span>
        </div>
      </div>
    </div>
  );
};
