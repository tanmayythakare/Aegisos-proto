export type SystemStatusType =
  | 'IDLE'
  | 'ATTACK_DETECTED'
  | 'AWAITING_HIL'
  | 'REMEDIATING'
  | 'REMEDIATED';

export interface DTPGNodeData {
  label: string;
  arn?: string;
  role?: string;
  risk_tier?: string;
  color?: string;
  technique?: string;
  technique_name?: string;
  tactic?: string;
  executed?: boolean;
  type?: string;
  target_type?: string;
  status?: string;
  borderColor?: string;
  bgColor?: string;
  classification?: string;
  [key: string]: any;
}

export interface DTPGNode {
  id: string;
  type: string;
  position: { x: number; y: number };
  data: DTPGNodeData;
}

export interface DTPGEdgeData {
  particleColor: string;
  flowSpeed: 'slow' | 'normal' | 'fast';
  [key: string]: any;
}

export interface DTPGEdge {
  id: string;
  source: string;
  target: string;
  animated: boolean;
  data?: DTPGEdgeData;
  style?: {
    stroke?: string;
    strokeWidth?: number;
    strokeDasharray?: string;
  };
}

export interface DTPGTopology {
  nodes: DTPGNode[];
  edges: DTPGEdge[];
}

export interface WARComponents {
  R_crit: number;
  P_imp: number;
  D_score: number;
  O_imp: number;
  formula: string;
  weights: {
    R: number;
    P: number;
    D: number;
    O: number;
  };
}

export interface IAMKey {
  AccessKeyId: string;
  Status: 'Active' | 'Inactive' | string;
  CreateDate: string;
  UserName: string;
}

export interface LedgerBlock {
  index: number;
  timestamp: string;
  operator_arn: string;
  action: string;
  pre_state_hash: string;
  post_state_hash: string;
  proposal_hash: string;
  verification_status: string;
  previous_hash: string;
  block_hash: string;
}

export interface Claim {
  claim_id?: string;
  epistemic_status: 'OBSERVED' | 'INFERRED';
  technique: string;
  target_arn: string;
  cited_event_ids: string[];
  description: string;
  timestamp?: string;
}

export interface SystemStatus {
  status: string;
  system_status: SystemStatusType;
  floci_port: number;
  floci_active: boolean;
  compromised_keys: IAMKey[];
  blast_radius_index: number;
  risk_level: string;
  prior_blast_radius_index: number;
  war_components: WARComponents;
  dtpg: DTPGTopology;
  audit_ledger: LedgerBlock[];
  latest_proposal?: any;
  latest_outcome?: any;
  hil_state?: string;
  target_user?: string;
  attack_stage?: number;
  ec2_workload?: any;
}

export interface AttackRequest {
  user_name?: string;
  stage?: number;
  use_cli?: boolean;
  inject_prompt_attack?: boolean;
}

export interface AttackResponse {
  status: string;
  message: string;
  attack_event: any;
  compromised_key: any;
  claims: Claim[];
  blast_radius_index: number;
  hil_state: string;
}

export interface RemediateRequest {
  operator_id: string;
  token: string;
  operator_role: string;
}

export interface RemediationResponse {
  status: string;
  message: string;
  outcome: any;
  ledger_block: LedgerBlock;
}

export interface ResetResponse {
  status: string;
  message: string;
}
