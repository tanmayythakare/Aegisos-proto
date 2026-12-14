import React, { useMemo, useState, useEffect } from 'react';
import {
  ReactFlow,
  Background,
  Controls,
  MiniMap,
  NodeTypes,
  EdgeTypes,
  Node,
  useReactFlow,
} from '@xyflow/react';
import '@xyflow/react/dist/style.css';

import { IdentityNode } from './nodes/IdentityNode';
import { ActionNode } from './nodes/ActionNode';
import { ResourceNode } from './nodes/ResourceNode';
import { TargetNode } from './nodes/TargetNode';
import { AnimatedParticleEdge } from './edges/AnimatedParticleEdge';
import { NodeInspectorDrawer } from './NodeInspectorDrawer';
import { DTPGTopology, DTPGNode } from '../../types/aegis';

interface DTPGCanvasProps {
  topology: DTPGTopology;
  stage?: number;
  systemStatus?: string;
}

// Client-Side Spatial Normalizer: Guarantees generous 140px open bridge between all cards
const SPACIOUS_LAYOUT_COORDS: Record<string, { x: number; y: number }> = {
  'node-identity-1': { x: 60, y: 160 },
  'node-action-1': { x: 480, y: 160 },
  'node-resource-1': { x: 900, y: 160 },
  'node-target-1': { x: 1320, y: 160 },
};

// Dynamic Viewport Auto-Framing Controller: Smoothly pans and zooms whenever new nodes are revealed
const CanvasAutoFramer: React.FC<{ nodeCount: number; stage: number; isRemediated: boolean }> = ({
  nodeCount,
  stage,
  isRemediated,
}) => {
  const { fitView } = useReactFlow();

  useEffect(() => {
    const timer = setTimeout(() => {
      fitView({
        padding: 0.22,
        duration: 700, // Smooth 700ms cinematic pan & zoom
        maxZoom: 0.75,
        minZoom: 0.35,
      });
    }, 100);
    return () => clearTimeout(timer);
  }, [nodeCount, stage, isRemediated, fitView]);

  return null;
};

export const DTPGCanvas: React.FC<DTPGCanvasProps> = ({
  topology,
  stage = 0,
  systemStatus,
}) => {
  const [selectedNode, setSelectedNode] = useState<DTPGNode | null>(null);

  const isAttackActive =
    systemStatus === 'ATTACK_DETECTED' || systemStatus === 'AWAITING_HIL';
  const isRemediated = systemStatus === 'REMEDIATED';

  const nodeTypes: NodeTypes = useMemo(
    () => ({
      identityNode: IdentityNode as any,
      actionNode: ActionNode as any,
      resourceNode: ResourceNode as any,
      targetNode: TargetNode as any,
    }),
    []
  );

  const edgeTypes: EdgeTypes = useMemo(
    () => ({
      default: AnimatedParticleEdge,
      animatedParticle: AnimatedParticleEdge,
    }),
    []
  );

  const onNodeClick = (_: React.MouseEvent, node: Node) => {
    setSelectedNode(node as unknown as DTPGNode);
  };

  const onPaneClick = () => {
    setSelectedNode(null);
  };

  const handleStageSelect = (nodeId: string) => {
    const target = (topology.nodes || []).find((n) => n.id === nodeId);
    if (target) {
      setSelectedNode(target);
    }
  };

  // Enhance nodes with guaranteed spacious coordinates & active selection ring
  const enhancedNodes = useMemo(() => {
    return (topology.nodes || []).map((n) => {
      const spaciousPos = SPACIOUS_LAYOUT_COORDS[n.id] || n.position;
      return {
        ...n,
        position: spaciousPos,
        selected: selectedNode?.id === n.id,
      };
    });
  }, [topology.nodes, selectedNode]);

  // Progressive Stage-based Node Revelation (reveals nodes one-by-one as commands run)
  const visibleNodes = useMemo(() => {
    return enhancedNodes.filter((node) => {
      // 01 Actor is always visible
      if (node.id === 'node-identity-1') return true;

      // 02 Action reveals at Stage >= 2 (Command 1: sts get-caller-identity)
      if (node.id === 'node-action-1') {
        return stage >= 2 || systemStatus === 'ATTACK_DETECTED' || systemStatus === 'AWAITING_HIL' || isRemediated;
      }

      // 03 Key reveals at Stage >= 3 (Command 2: iam create-access-key)
      if (node.id === 'node-resource-1') {
        return stage >= 3 || systemStatus === 'AWAITING_HIL' || isRemediated;
      }

      // 04 S3 Target reveals at Stage >= 4 (Command 3: s3 ls customer-vault)
      if (node.id === 'node-target-1') {
        return stage >= 4 || systemStatus === 'AWAITING_HIL' || isRemediated;
      }

      return true;
    });
  }, [enhancedNodes, stage, systemStatus, isRemediated]);

  // Edges: Only show edges where both source and target nodes are currently visible
  const visibleNodeIds = useMemo(() => new Set(visibleNodes.map((n) => n.id)), [visibleNodes]);

  const visibleEdges = useMemo(() => {
    return (topology.edges || []).filter(
      (edge) => visibleNodeIds.has(edge.source) && visibleNodeIds.has(edge.target)
    );
  }, [topology.edges, visibleNodeIds]);

  const hasPersistenceRevealed = stage >= 3 || systemStatus === 'AWAITING_HIL' || isRemediated;
  const hasTargetRevealed = stage >= 4 || systemStatus === 'AWAITING_HIL' || isRemediated;

  return (
    <div className="w-full h-[540px] bg-slate-50 rounded-2xl border border-slate-200/90 shadow-xs overflow-hidden relative group flex flex-col">
      {/* Canvas Top Bar: Status & Kill-Chain Breadcrumb Navigation */}
      <div className="p-3.5 border-b border-slate-200 bg-white flex flex-wrap items-center justify-between gap-3 z-10">
        <div className="flex items-center space-x-2.5">
          <span className="h-2.5 w-2.5 rounded-full bg-emerald-500" />
          <span className="text-xs font-mono font-semibold text-slate-900 tracking-wider">
            Directed Temporal Provenance Graph (DTPG)
          </span>
          <span className="text-[10px] font-mono text-blue-700 px-2 py-0.5 rounded-md bg-blue-50 border border-blue-200 font-semibold">
            {stage === 0
              ? 'Stage 0: Baseline'
              : stage === 2
              ? 'Stage 2: Reconnaissance'
              : stage === 3
              ? 'Stage 3: Persistence'
              : 'Stage 4: Breach Gated'}
          </span>
        </div>

        {/* Kill Chain Stage Breadcrumbs (Interactive & Progressively Unlocked) */}
        <div className="flex items-center space-x-1 sm:space-x-2 text-[10px] font-mono text-slate-500">
          <button
            onClick={() => handleStageSelect('node-identity-1')}
            className={`transition-all px-2.5 py-1 rounded-lg border cursor-pointer ${
              selectedNode?.id === 'node-identity-1'
                ? 'bg-blue-50 text-blue-700 border-blue-200 font-semibold'
                : 'border-transparent text-slate-600 hover:text-slate-900 hover:bg-slate-100'
            }`}
          >
            01 Actor
          </button>
          <span className="text-slate-400">→</span>
          <button
            onClick={() => hasPersistenceRevealed && handleStageSelect('node-action-1')}
            disabled={!hasPersistenceRevealed}
            className={`transition-all px-2.5 py-1 rounded-lg border ${
              !hasPersistenceRevealed
                ? 'border-transparent text-slate-300 cursor-not-allowed'
                : selectedNode?.id === 'node-action-1'
                ? 'bg-amber-50 text-amber-700 border-amber-200 font-semibold cursor-pointer'
                : 'border-transparent text-slate-600 hover:text-slate-900 hover:bg-slate-100 cursor-pointer'
            }`}
          >
            02 Persistence
          </button>
          <span className="text-slate-400">→</span>
          <button
            onClick={() => hasPersistenceRevealed && handleStageSelect('node-resource-1')}
            disabled={!hasPersistenceRevealed}
            className={`transition-all px-2.5 py-1 rounded-lg border ${
              !hasPersistenceRevealed
                ? 'border-transparent text-slate-300 cursor-not-allowed'
                : selectedNode?.id === 'node-resource-1'
                ? 'bg-rose-50 text-rose-700 border-rose-200 font-semibold cursor-pointer'
                : 'border-transparent text-slate-600 hover:text-slate-900 hover:bg-slate-100 cursor-pointer'
            }`}
          >
            03 IAM Key
          </button>
          <span className="text-slate-400">→</span>
          <button
            onClick={() => hasTargetRevealed && handleStageSelect('node-target-1')}
            disabled={!hasTargetRevealed}
            className={`transition-all px-2.5 py-1 rounded-lg border ${
              !hasTargetRevealed
                ? 'border-transparent text-slate-300 cursor-not-allowed'
                : selectedNode?.id === 'node-target-1'
                ? 'bg-emerald-50 text-emerald-700 border-emerald-200 font-semibold cursor-pointer'
                : 'border-transparent text-slate-600 hover:text-slate-900 hover:bg-slate-100 cursor-pointer'
            }`}
          >
            04 S3 Target
          </button>
        </div>
      </div>

      {/* React Flow Viewport with 140px Open Bridges */}
      <div className="flex-1 w-full h-full relative">
        <ReactFlow
          nodes={visibleNodes as any[]}
          edges={visibleEdges as any[]}
          nodeTypes={nodeTypes}
          edgeTypes={edgeTypes}
          onNodeClick={onNodeClick}
          onPaneClick={onPaneClick}
          fitView
          fitViewOptions={{ padding: 0.22, maxZoom: 0.75, minZoom: 0.4 }}
          minZoom={0.4}
          maxZoom={1.1}
          defaultViewport={{ x: 60, y: 40, zoom: 0.75 }}
          proOptions={{ hideAttribution: true }}
        >
          <CanvasAutoFramer
            nodeCount={visibleNodes.length}
            stage={stage}
            isRemediated={isRemediated}
          />
          <Background color="#cbd5e1" gap={28} size={1} />
          <Controls className="!bg-white !border-slate-200 !text-slate-700 !bottom-4 !left-4 !rounded-xl !shadow-xs" />
          <MiniMap
            nodeColor={(node: any) => {
              if (node.id === 'node-action-1') return '#f59e0b';
              if (node.id === 'node-resource-1') {
                return node.data?.status === 'Active' ? '#dc2626' : '#16a34a';
              }
              if (node.id === 'node-target-1') {
                return node.data?.status === 'THREAT_EXPOSED' ? '#dc2626' : '#16a34a';
              }
              return '#2563eb';
            }}
            maskColor="rgba(241, 245, 249, 0.7)"
            className="!bg-white !border !border-slate-200 !rounded-xl !overflow-hidden !bottom-4 !right-4 hidden md:block shadow-xs"
            style={{ width: 140, height: 80 }}
          />
        </ReactFlow>

        {/* Slide-out Inspector Drawer */}
        <NodeInspectorDrawer
          node={selectedNode}
          onClose={() => setSelectedNode(null)}
        />
      </div>
    </div>
  );
};
