import { useState, useEffect, useCallback } from 'react';
import {
  SystemStatus,
  Claim,
  AttackResponse,
  RemediationResponse,
} from '../types/aegis';
import { api } from '../services/api';
import { useSSE } from './useSSE';

export interface ToastItem {
  id: string;
  type: 'attack' | 'warning' | 'success' | 'info';
  title: string;
  message: string;
  timestamp: string;
}

export function useAegisState() {
  const [status, setStatus] = useState<SystemStatus | null>(null);
  const [claims, setClaims] = useState<Claim[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [mutating, setMutating] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [toasts, setToasts] = useState<ToastItem[]>([]);

  const addToast = useCallback((toast: Omit<ToastItem, 'id' | 'timestamp'>) => {
    const id = Math.random().toString(36).substring(2, 9);
    const newToast: ToastItem = {
      ...toast,
      id,
      timestamp: new Date().toLocaleTimeString(),
    };
    setToasts((prev) => [newToast, ...prev].slice(0, 5));
  }, []);

  const dismissToast = useCallback((id: string) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const refreshStatus = useCallback(async () => {
    try {
      const data = await api.getStatus();
      setStatus(data);
      setError(null);
    } catch (err: any) {
      setError(err.message || 'Failed to fetch status');
    } finally {
      setLoading(false);
    }
  }, []);

  // Initial status fetch + 1500ms Fallback Polling Loop for 100% resilient UI synchronization
  useEffect(() => {
    refreshStatus();
    const interval = setInterval(() => {
      refreshStatus();
    }, 1500);
    return () => clearInterval(interval);
  }, [refreshStatus]);

  // Real-time synchronization via SSE
  const handleSSEEvent = useCallback(
    (payload: { event: string; timestamp: string; data: Record<string, any> }) => {
      refreshStatus();
      if (payload.event === 'ATTACK_DETECTED') {
        addToast({
          type: 'attack',
          title: 'Adversarial Breach Detected',
          message: 'IAM credential compromised. WAR Blast Radius escalated to 72.',
        });
      } else if (payload.event === 'ATTACK_STAGE_UPDATE') {
        const stageNum = payload.data?.stage || 2;
        const stageName = payload.data?.stage_name || 'Terminal Threat Activity';
        addToast({
          type: stageNum >= 4 ? 'attack' : 'warning',
          title: `Stage ${stageNum} Escalation`,
          message: `${stageName} detected via real-time AWS CLI.`,
        });
      } else if (payload.event === 'REMEDIATION_COMPLETE') {
        addToast({
          type: 'success',
          title: 'Autonomous Threat Neutralized',
          message: 'Credential deactivated in Floci. Cryptographic block committed to SHA-256 ledger.',
        });
      } else if (payload.event === 'SYSTEM_RESET') {
        addToast({
          type: 'info',
          title: 'System State Reset',
          message: 'All cloud resources restored to clean baseline.',
        });
      }
    },
    [refreshStatus, addToast]
  );

  const { isConnected: isSSEConnected } = useSSE('/api/events/stream', handleSSEEvent);

  // Trigger Attack Mutation
  const triggerAttack = async (
    userName: string = 'dev-lead',
    stage: number = 4,
    useCli: boolean = true,
    injectPromptAttack: boolean = false
  ) => {
    setMutating(true);
    setError(null);
    try {
      const res: AttackResponse = await api.triggerAttack({
        user_name: userName,
        stage: stage,
        use_cli: useCli,
        inject_prompt_attack: injectPromptAttack,
      });
      await refreshStatus();
      addToast({
        type: 'attack',
        title: `Attack Phase Executed (Stage ${stage})`,
        message: `Simulated attack active on user ${userName}. BRI: ${res.blast_radius_index}`,
      });
      return res;
    } catch (err: any) {
      setError(err.message || 'Attack execution failed');
      addToast({
        type: 'warning',
        title: 'Attack Execution Failed',
        message: err.message || 'Check mock cloud status',
      });
      throw err;
    } finally {
      setMutating(false);
    }
  };

  // Execute Remediation Mutation
  const executeRemediation = async (
    operatorId: string = 'secops-lead@enterprise.cloud',
    token: string = 'APPROVED',
    operatorRole: string = 'SecOps Lead'
  ) => {
    setMutating(true);
    setError(null);
    try {
      const res: RemediationResponse = await api.executeRemediation({
        operator_id: operatorId,
        token: token,
        operator_role: operatorRole,
      });
      await refreshStatus();
      addToast({
        type: 'success',
        title: 'Remediation Applied',
        message: `Action executed: ${res.outcome?.action_template || 'Key Deactivation'}.`,
      });
      return res;
    } catch (err: any) {
      setError(err.message || 'Remediation failed');
      addToast({
        type: 'warning',
        title: 'Remediation Failed',
        message: err.message || 'Action was rejected by HIL barrier',
      });
      throw err;
    } finally {
      setMutating(false);
    }
  };

  // Reset System State
  const resetSystem = async () => {
    setMutating(true);
    try {
      await api.resetSystem();
      await refreshStatus();
      addToast({
        type: 'info',
        title: 'Baseline Restored',
        message: 'System state and graph reset to initial conditions.',
      });
    } catch (err: any) {
      setError(err.message || 'Failed to reset system');
    } finally {
      setMutating(false);
    }
  };

  return {
    status,
    claims,
    loading,
    mutating,
    error,
    toasts,
    isSSEConnected,
    refreshStatus,
    triggerAttack,
    executeRemediation,
    resetSystem,
    dismissToast,
  };
}
