import {
  SystemStatus,
  AttackRequest,
  AttackResponse,
  RemediateRequest,
  RemediationResponse,
  ResetResponse,
} from '../types/aegis';

const BASE_URL = '';

export const api = {
  async getStatus(): Promise<SystemStatus> {
    const res = await fetch(`${BASE_URL}/api/status`);
    if (!res.ok) {
      throw new Error(`Failed to fetch system status: ${res.statusText}`);
    }
    return res.json();
  },

  async triggerAttack(payload: AttackRequest = {}): Promise<AttackResponse> {
    const res = await fetch(`${BASE_URL}/api/attack`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(payload),
    });
    if (!res.ok) {
      const errorData = await res.json().catch(() => ({}));
      throw new Error(errorData.detail || `Attack trigger failed: ${res.statusText}`);
    }
    return res.json();
  },

  async executeRemediation(payload: RemediateRequest): Promise<RemediationResponse> {
    const res = await fetch(`${BASE_URL}/api/remediate`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(payload),
    });
    if (!res.ok) {
      const errorData = await res.json().catch(() => ({}));
      throw new Error(errorData.detail || `Remediation execution rejected: ${res.statusText}`);
    }
    return res.json();
  },

  async resetSystem(): Promise<ResetResponse> {
    const res = await fetch(`${BASE_URL}/api/reset`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({}),
    });
    if (!res.ok) {
      throw new Error(`Reset system failed: ${res.statusText}`);
    }
    return res.json();
  },
};
