import React from 'react';
import { BaseEdge, EdgeProps, getSmoothStepPath } from '@xyflow/react';

export const AnimatedParticleEdge: React.FC<EdgeProps> = ({
  id,
  sourceX,
  sourceY,
  targetX,
  targetY,
  sourcePosition,
  targetPosition,
  style = {},
  markerEnd,
  data,
}) => {
  const [edgePath] = getSmoothStepPath({
    sourceX,
    sourceY,
    sourcePosition,
    targetX,
    targetY,
    targetPosition,
    borderRadius: 20,
  });

  const particleColor = (data?.particleColor as string) || '#dc2626';
  const flowSpeed = (data?.flowSpeed as string) || 'normal';
  const isAnimated = data?.animated !== false && particleColor !== '#16a34a';
  const animDuration =
    flowSpeed === 'fast' ? '1.2s' : flowSpeed === 'slow' ? '2.8s' : '1.8s';

  const enhancedStyle: React.CSSProperties = {
    ...style,
    strokeWidth: 2,
    stroke: particleColor === '#16a34a' ? '#16a34a' : '#dc2626',
  };

  return (
    <>
      <BaseEdge id={id} path={edgePath} style={enhancedStyle} markerEnd={markerEnd} />
      {/* Stream Particle: Crisp solid circle with zero blur/glow */}
      {isAnimated && (
        <circle r="4" fill={particleColor}>
          <animateMotion
            dur={animDuration}
            repeatCount="indefinite"
            path={edgePath}
            rotate="auto"
          />
        </circle>
      )}
    </>
  );
};
