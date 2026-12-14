# Project: AegisOS Phase-0 Prototype

## Architecture
AegisOS is an evidence-grounded, state-governed autonomous cloud incident response and threat correlation platform for AWS. It detects compromised IAM credentials, enforces mathematical blast-radius safety bounds, and applies human-authorized deactivations via local AWS emulation.

```
                           [AWS CLI v2 / Boto3 SDK]
                                      |
                +---------------------+---------------------+
                |                                           |
      (HTTP POST port 4566)                        (In-Process Python Call)
                |                                           |
                v                                           v
     +----------------------+                   +----------------------+
     |  LocalFlociServer    |                   |  AegisAWSHarness     |
     | (http.server/uvicorn)|                   |  (Transparent Proxy) |
     +----------+-----------+                   +-----------+----------+
                | (Parses Action query)                     |
                |                                           | (Fallback if 4566 down)
                +-------------------->+<--------------------+
                                      |
                                      v
                         +-------------------------+
                         |   LocalAWSStateMachine  |
                         | - IAM Users & Keys      |
                         | - S3 Buckets & Objects  |
                         | - SQS FIFO Queue Store  |
                         | - VPC & Security Groups |
                         +-------------------------+
                                      |
                                      v (Telemetry Events)
                         +-------------------------+
                         |   Telemetry Ingestion   |
                         | - Pydantic v2 Schemas   |
                         | - Intent Watchdog       |
                         | - IsolateGPT Delimiters |
                         +-------------------------+
                                      |
                                      v (Sanitized Events)
                         +-------------------------+
                         |   Epistemic Forensics   |
                         | - Provenance Store      |
                         | - MITRE T1078 / T1098   |
                         | - OBSERVED / INFERRED   |
                         | - Citation Validator    |
                         +-------------------------+
                                      |
                                      v (Validated Findings)
                         +-------------------------+
                         |   WAR Risk Engine       |
                         | - BRI = 0.35R + 0.25P + |
                         |         0.25D + 0.15O   |
                         | - Prod: 72, Stage: <=25 |
                         | - Declarative Catalog   |
                         +-------------------------+
                                      |
                                      v (Remediation Plan)
                         +-------------------------+
                         |   Governance & Ledger   |
                         | - HIL Approval Barrier  |
                         | - Static Boto3 Executor |
                         | - Inactive Verification |
                         | - 10-Field SHA-256 Chain|
                         +-------------------------+
                                      |
                 +--------------------+--------------------+
                 |                                         |
                 v                                         v
     +-----------------------+                 +-----------------------+
     |   FastAPI SSE Server  | <-------------> | React Flow Dashboard  |
     |   (port 8000)         |   (real-time)   | (port 5173 / dist)    |
     +-----------------------+                 +-----------------------+
```

---

## Feature Inventory
Every feature from the Survey phase is mapped to an assigned milestone.

| # | Feature | Description | Milestone | Source |
|---|---------|-------------|-----------|--------|
| 1 | Dual-Mode AWS Boto3 Harness | Connects to `http://localhost:4566` with zero-failure fallback to `LocalAWSStateMachine` | M1 | Survey (R1, AC1) |
| 2 | Cloud Baseline Provisioner | Provisions VPC, S3 confidential vault, and IAM user `compromised-dev` | M1 | Survey (R1) |
| 3 | AWS CLI Attack Simulator | Injects attacks via official AWS CLI `aws --endpoint-url=http://localhost:4566 iam create-access-key` | M1 | Survey (R1, AC1) |
| 4 | High-Fidelity Local State Machine | In-memory state tracking for IAM users, keys, S3 buckets, SQS queues matching Boto3 dict schemas | M1 | Survey (R1, AC1) |
| 5 | Embedded LocalFlociServer | HTTP server on `127.0.0.1:4566` supporting AWS Query protocol for IAM/S3/SQS | M1 | Survey (R1, AC1) |
| 6 | SQS FIFO Ingestion Engine | Reads from `aegis-telemetry-ingest.fifo` respecting `MessageGroupId` and deduplication | M2 | Survey (R2) |
| 7 | Pydantic v2 CloudTrail Event Model | Strict validation of CloudTrail events: RFC 3339 timestamps and AWS ARN regex | M2 | Survey (R2, AC2) |
| 8 | Pydantic v2 GuardDuty ASFF Model | Strict validation of Amazon Security Finding Format (ASFF) findings | M2 | Survey (R2, AC2) |
| 9 | Intent Analyzer Watchdog | Scans untrusted log fields for prompt-injection / adversarial instruction override signatures | M2 | Survey (R2, AC3) |
| 10 | IsolateGPT Delimiter Engine | Encloses untrusted attributes in `<<<DATA: ... >>>` delimiters with breakout neutralization | M2 | Survey (R2, AC3) |
| 11 | Provenance Evidence Store | Append-only store of verified ingested event IDs, ARNs, and event hashes | M3 | Survey (R3, AC4) |
| 12 | Forensic Investigator Agent | Analyzes security incidents, maps attack steps, assigns epistemic tags, generates structured report | M3 | Survey (R3) |
| 13 | MITRE ATT&CK Mapper | Correlates incident steps to T1078 (Valid Accounts) and T1098 (Account Manipulation) | M3 | Survey (R3) |
| 14 | Epistemic Status Tagger | Enforces epistemic categorization on every assertion (`OBSERVED` vs `INFERRED`) | M3 | Survey (R3) |
| 15 | Non-LLM Claim & Citation Validator | Deterministic gating algorithm: verifies 100% of cited event IDs and ARNs exist in Provenance Store | M3 | Survey (R3, AC4) |
| 16 | WAR Blast-Radius Calculator | Computes $\text{BRI} = 0.35 R_{\text{crit}} + 0.25 P_{\text{imp}} + 0.25 D_{\text{score}} + 0.15 O_{\text{imp}}$ | M4 | Survey (R4, AC5) |
| 17 | Asset Profile Calibrator | Calibrates asset weights: Production credentials = 72.0, Staging/Test credentials <= 25.0 | M4 | Survey (R4, AC5) |
| 18 | Declarative Remediation Generator | Emits structured JSON parameters mapping strictly to pre-approved catalog template (`DISABLE_IAM_ACCESS_KEY`) | M4 | Survey (R4) |
| 19 | FastAPI SSE Event Stream | Server-Sent Events endpoint (`/api/events/stream`) pushing live telemetry, DTPG, and BRI updates | M5 | Survey (R5) |
| 20 | React Flow DTPG Attack Canvas | Interactive zoomable Directed Temporal Provenance Graph with custom nodes and controls using `@xyflow/react` | M5 | Survey (R5, AC6) |
| 21 | Animated Glowing Edge Particles | Custom React Flow SVG edge component with animated glowing particle markers | M5 | Survey (R5, AC6) |
| 22 | Real-Time SQS Queue Metrics Widget | Displays queue depth, inflight count, processed count, deduplication stats | M5 | Survey (R5) |
| 23 | Dynamic Blast Radius Gauge | Speedometer/gauge component rendering BRI score with color thresholds | M5 | Survey (R5) |
| 24 | Capability-Gated HIL Barrier | Halts execution pipeline and prompts for explicit operator approval before mutating cloud state | M6 | Survey (R6, AC7) |
| 25 | Static Boto3 Remediation Executor | Executes `update_access_key(Status='Inactive')` using static SDK logic upon approval | M6 | Survey (R6, AC8) |
| 26 | State Transition Verifier | Queries Floci/Mock via `list_access_keys` to confirm status transitioned to `Inactive` | M6 | Survey (R6, AC8) |
| 27 | 10-Field SHA-256 Chained Audit Ledger | Computes SHA-256 hash over exactly 10 canonical preimage fields and links to previous block | M6 | Survey (R6, AC9) |
| 28 | Review 2 Presentation Slide Deck | 12 complete slides documenting AegisOS architecture, demo, and team speaking sections in `AegisOS_Slides.md` | M6 | Survey (AC11) |
| 29 | Headless E2E Test Suite Runner | Automated test runner in `test_pipeline.py` verifying all 11 Acceptance Criteria exiting 0 | Final | Survey (AC10) |
| 30 | Adversarial Coverage Hardening | White-box stress tests verifying edge cases, injection attempts, and state invariants | Final | Survey (Tier 5) |

---

## Milestones

| # | Name | Scope | Dependencies | Status |
|---|------|-------|-------------|--------|
| M1 | AWS Cloud Emulation & Attack Injection | `aegis/aws/`: Dual-mode harness, `LocalAWSStateMachine`, `LocalFlociServer` on port 4566, `AttackSimulator`, CLI attack integration (Features 1-5) | none | DONE |
| M2 | Telemetry Ingestion & Prompt Watchdog | `aegis/ingestion/`: Pydantic v2 schemas (`CloudTrailEvent`, `GuardDutyFinding`), RFC 3339 & ARN validation, `IntentAnalyzer`, `IsolateGPT` delimiters, SQS FIFO consumer (Features 6-10) | M1 | IN_PROGRESS |
| M3 | Epistemic Forensics & Citation Validator | `aegis/forensics/`: `ProvenanceStore`, Gemini/Rule-based Investigator, MITRE T1078/T1098 correlation, `OBSERVED`/`INFERRED` epistemic tagging, deterministic `CitationValidator` (Features 11-15) | M2 | PLANNED |
| M4 | Blast-Radius Risk Engine & Remediation | `aegis/risk/`: WAR formulation ($0.35 R_{\text{crit}} + 0.25 P_{\text{imp}} + 0.25 D_{\text{score}} + 0.15 O_{\text{imp}}$ -> Prod 72.0, Staging <= 25), declarative `DISABLE_IAM_ACCESS_KEY` plan generator (Features 16-18) | M3 | PLANNED |
| M5 | FastAPI SSE & React Flow Dashboard | `aegis/api/`: FastAPI server & SSE streaming; `dashboard/`: React 18 + TS + Tailwind + `@xyflow/react` DTPG with glowing edge particles, SQS metrics, dynamic BRI gauge, HIL modal (Features 19-23) | M3, M4 | PLANNED |
| M6 | HIL Governance, Ledger & Presentation Deck | `aegis/governance/`: Capability-gated HIL barrier, static Boto3 executor, Inactive transition verifier, 10-field SHA-256 chained audit ledger; `AegisOS_Slides.md`: 12 presentation slides with assigned team sections (Features 24-28) | M4, M5 | PLANNED |
| Final | E2E Test Suite Pass & Adversarial Hardening | Phase 1: `test_pipeline.py` verifying all 11 Acceptance Criteria (AC1-AC11) exiting 0; Phase 2: Adversarial coverage hardening (Features 29-30) | M1-M6 | PLANNED |

---

## Interface Contracts

### M1 (AWS Emulation) ↔ M2 (Ingestion)
- Output of M1: Raw CloudTrail dicts and GuardDuty ASFF findings pushed to SQS FIFO queue or returned directly:
  - Event ID: UUID string
  - Event Time: RFC 3339 string (`%Y-%m-%dT%H:%M:%SZ`)
  - User Identity: `type="IAMUser"`, `arn="arn:aws:iam::123456789012:user/compromised-dev"`, `userName="compromised-dev"`
  - Event Name: `CreateAccessKey`

### M2 (Ingestion) ↔ M3 (Forensics)
- `TelemetryEvent` Pydantic v2 model:
  ```python
  class TelemetryEvent(BaseModel):
      event_id: str
      timestamp: str  # RFC 3339
      event_source: str
      event_name: str
      principal_arn: str
      resource_arn: str
      source_ip: str
      user_agent: str
      request_parameters: dict
      is_adversarial: bool
      sanitized_payload: str  # wrapped in <<<DATA: ... >>>
  ```

### M3 (Forensics) ↔ M4 (Risk Engine)
- `ForensicAssessmentReport`:
  ```python
  class Claim(BaseModel):
      claim_id: str
      statement: str
      epistemic_status: Literal["OBSERVED", "INFERRED"]
      cited_event_ids: list[str]
      cited_arns: list[str]

  class ForensicAssessmentReport(BaseModel):
      incident_id: str
      target_user: str
      target_arn: str
      mitre_techniques: list[str]  # e.g. ["T1078", "T1098"]
      claims: list[Claim]
      attack_hops: list[dict]
      is_verified: bool
  ```

### M4 (Risk Engine) ↔ M6 (Governance)
- `RemediationProposal`:
  ```python
  class RemediationProposal(BaseModel):
      template_id: Literal["DISABLE_IAM_ACCESS_KEY"]
      target_resource_arn: str
      parameters: dict  # {"user_name": str, "access_key_id": str, "desired_status": "Inactive"}
      rationale: str
      blast_radius_index: float  # 72.0 for prod, <= 25.0 for staging
      risk_level: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
  ```

### M6 (Governance) ↔ Audit Ledger
- Canonical Preimage Fields (10 items):
  `block_index | timestamp_rfc3339 | previous_hash | incident_id | action_type | target_arn | remediation_params_hash | authorized_by | epistemic_status | blast_radius_index`

---

## Code Layout

```
H:\Projects\AegisOS-Prototype/
├── .agents/teamwork/                       # Multi-agent metadata & handoffs
├── aegis/                                  # Core AegisOS Python package
│   ├── __init__.py
│   ├── config.py
│   ├── aws/                                # M1
│   │   ├── __init__.py
│   │   ├── state_machine.py
│   │   ├── local_floci_server.py
│   │   ├── harness.py
│   │   └── attack_generator.py
│   ├── ingestion/                          # M2
│   │   ├── __init__.py
│   │   ├── schemas.py
│   │   ├── watchdog.py
│   │   └── sqs_consumer.py
│   ├── forensics/                          # M3
│   │   ├── __init__.py
│   │   ├── provenance_store.py
│   │   ├── epistemic_engine.py
│   │   └── citation_validator.py
│   ├── risk/                               # M4
│   │   ├── __init__.py
│   │   ├── war_model.py
│   │   └── declarative_remediation.py
│   ├── governance/                         # M6
│   │   ├── __init__.py
│   │   ├── hil_barrier.py
│   │   ├── executor.py
│   │   └── audit_ledger.py
│   └── api/                                # M5
│       ├── __init__.py
│       ├── app.py
│       └── sse_manager.py
├── dashboard/                              # M5 (React 18 + TS + Vite + Tailwind + @xyflow/react)
│   ├── index.html
│   ├── package.json
│   ├── tsconfig.json
│   ├── vite.config.ts
│   ├── tailwind.config.js
│   └── src/
│       ├── main.tsx
│       ├── App.tsx
│       ├── components/
│       │   ├── DTPGraph.tsx
│       │   ├── BlastRadiusGauge.tsx
│       │   ├── QueueMetrics.tsx
│       │   ├── HILApprovalModal.tsx
│       │   └── LedgerViewer.tsx
│       └── hooks/
│           └── useAegisSSE.ts
├── test_pipeline.py                        # Final Milestone: Automated Headless Test Suite (AC1-AC11)
├── AegisOS_Slides.md                       # M6: Review 2 Presentation Slide Deck (12 Slides)
├── requirements.txt
└── README.md
```
