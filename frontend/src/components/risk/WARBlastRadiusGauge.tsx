import React, { useState, useEffect } from 'react';
import { AlertCircle, ShieldCheck } from 'lucide-react';
import { WARComponents } from '../../types/aegis';

interface WARBlastRadiusGaugeProps {
  score: number;
  components?: WARComponents;
}

export const WARBlastRadiusGauge: React.FC<WARBlastRadiusGaugeProps> = ({
  score,
  components,
}) => {
  const normalizedTarget = Math.min(Math.max(score, 0), 100);
  const [displayScore, setDisplayScore] = useState<number>(normalizedTarget);

  // Smooth numeric counter animation
  useEffect(() => {
    let animationFrameId: number;
    const startValue = displayScore;
    const endValue = normalizedTarget;
    const startTime = performance.now();
    const duration = 650; // ms

    const step = (currentTime: number) => {
      const elapsed = currentTime - startTime;
      const progress = Math.min(elapsed / duration, 1);
      // Ease out cubic
      const easeProgress = 1 - Math.pow(1 - progress, 3);
      const currentVal = startValue + (endValue - startValue) * easeProgress;
      setDisplayScore(currentVal);

      if (progress < 1) {
        animationFrameId = requestAnimationFrame(step);
      }
    };

    animationFrameId = requestAnimationFrame(step);

    return () => {
      cancelAnimationFrame(animationFrameId);
    };
  }, [normalizedTarget]);

  const radius = 64;
  const circumference = 2 * Math.PI * radius;
  const strokeDashoffset = circumference - (normalizedTarget / 100) * circumference;

  const isCritical = normalizedTarget >= 70;

  const getColor = () => {
    if (isCritical) return '#dc2626';
    if (normalizedTarget > 25) return '#f59e0b';
    return '#16a34a';
  };

  return (
    <div className="bg-white border border-slate-200/90 rounded-2xl p-5 shadow-xs flex flex-col items-center justify-between">
      <div className="w-full flex items-center justify-between mb-2">
        <span className="text-xs font-mono font-semibold tracking-wider text-slate-800">
          WAR BLAST RADIUS INDEX (BRI)
        </span>
        {isCritical ? (
          <span className="flex items-center space-x-1 text-[11px] font-mono font-semibold text-rose-700 bg-rose-50 px-2 py-0.5 rounded border border-rose-200">
            <AlertCircle className="w-3.5 h-3.5 text-rose-600" />
            <span>CRITICAL RISK</span>
          </span>
        ) : (
          <span className="flex items-center space-x-1 text-[11px] font-mono font-semibold text-emerald-700 bg-emerald-50 px-2 py-0.5 rounded border border-emerald-200">
            <ShieldCheck className="w-3.5 h-3.5 text-emerald-600" />
            <span>CONTAINED</span>
          </span>
        )}
      </div>

      {/* Circular Gauge */}
      <div className="relative flex items-center justify-center my-3">
        <svg className="w-40 h-40 transform -rotate-90">
          <circle
            cx="80"
            cy="80"
            r={radius}
            stroke="#e2e8f0"
            strokeWidth="10"
            fill="transparent"
          />
          <circle
            cx="80"
            cy="80"
            r={radius}
            stroke={getColor()}
            strokeWidth="10"
            fill="transparent"
            strokeDasharray={circumference}
            strokeDashoffset={strokeDashoffset}
            strokeLinecap="round"
            className="transition-all duration-700 ease-out"
          />
        </svg>

        <div className="absolute flex flex-col items-center justify-center text-center">
          <span
            className="text-4xl font-mono font-bold tracking-tight transition-colors duration-500 tabular-nums"
            style={{ color: getColor() }}
          >
            {displayScore.toFixed(0)}
          </span>
          <span className="text-[10px] font-mono text-slate-400 uppercase tracking-widest mt-0.5">
            / 100 BRI
          </span>
        </div>
      </div>

      {/* Formula Breakdown */}
      <div className="w-full bg-slate-50 rounded-xl p-3 border border-slate-200 font-mono text-[10px] space-y-1.5">
        <div className="text-slate-600 text-center">
          BRI = (R_crit×0.35 + P_imp×0.25 + D_score×0.20 + O_imp×0.20) × 100
        </div>
        {components && (
          <div className="grid grid-cols-4 gap-1 text-center pt-1 border-t border-slate-200">
            <div title="Resource Criticality (Weight: 35%)">
              <span className="text-slate-500 block">R_crit</span>
              <span className="text-blue-700 font-semibold">{components.R_crit}</span>
            </div>
            <div title="Permission Impact (Weight: 25%)">
              <span className="text-slate-500 block">P_imp</span>
              <span className="text-blue-700 font-semibold">{components.P_imp}</span>
            </div>
            <div title="Data Exposure Score (Weight: 20%)">
              <span className="text-slate-500 block">D_score</span>
              <span className="text-blue-700 font-semibold">{components.D_score}</span>
            </div>
            <div title="Operational Impact (Weight: 20%)">
              <span className="text-slate-500 block">O_imp</span>
              <span className="text-blue-700 font-semibold">{components.O_imp}</span>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
