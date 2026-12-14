# Original User Request

## Initial Request — 2026-10-21T14:44:46Z

# Teamwork Project Prompt — Draft

> Status: Launched — Delegated to Teamwork Multi-Agent System
> Goal: Multi-agent execution of AegisOS Phase-0 Prototype and Review 2 Deliverables
> Requested team: Full Corporate Engineering Squad (Principal Architect, Cloud Security Engineer, Full-Stack React/FastAPI Engineer, QA Automation, Cloud SRE)

AegisOS is an evidence-grounded, state-governed autonomous cloud incident response and threat correlation platform for AWS that detects compromised IAM credentials, enforces mathematical blast-radius safety bounds, and applies human-authorized deactivations via local Floci AWS emulation.

Working directory: `H:\Projects\AegisOS-Prototype`
Integrity mode: demo

## Requirements

### R1. Local AWS Cloud Emulation & Command-Line Attack Injection
The system must interface with a local AWS environment running on `http://localhost:4566` using wire-compatible AWS SDKs (`boto3`). It must provision a realistic enterprise cloud environment (VPC, confidential S3 bucket, developer IAM users) and support triggering attacks via the official AWS CLI (`aws --endpoint-url=http://localhost:4566 iam create-access-key --user-name compromised-dev`). If Docker is offline, a high-fidelity local state machine must transparently serve as a zero-failure fallback.

### R2. Defense-in-Depth Ingestion & Prompt-Injection Watchdog
The telemetry ingestion pipeline must parse inbound events from Amazon SQS FIFO into strict Pydantic v2 schemas validating RFC 3339 timestamps and AWS ARNs. Untrusted log fields must pass through an Intent Analyzer that scans for adversarial instruction-override signatures and encloses attributes in `<<<DATA: ... >>>` delimiters (IsolateGPT pattern) before multi-agent reasoning.

### R3. Multi-Agent Forensic Triage & Deterministic Citation Gating
A read-only Investigator Agent (Gemini) must analyze the threat, correlate the attack path to MITRE ATT&CK techniques (T1078 / T1098), and tag claims with epistemic status (`OBSERVED`, `INFERRED`). A non-LLM Claim & Citation Validator must intercept the report and deterministically verify that 100% of cited event IDs and resource ARNs exist in the provenance store, automatically rejecting hallucinated attack hops.

### R4. Mathematical Blast-Radius Index (WAR Model) & Declarative Remediation
The risk engine must calculate the Blast-Radius Index (BRI) dynamically using the 4-component Write-Action-Read formulation ($0.35 R_{\text{crit}} + 0.25 P_{\text{imp}} + 0.25 D_{\text{score}} + 0.15 O_{\text{imp}}$), yielding $\text{BRI} = 72$ for production credentials with dependencies, while evaluating to $\text{BRI} \le 25$ for isolated test users. Remediation proposals must emit zero executable code, outputting declarative parameters mapping strictly to pre-approved catalog templates (`DISABLE_IAM_ACCESS_KEY`).

### R5. Interactive React Flow SecOps Dashboard & Real-Time Sync
A modern React 18 + TypeScript + Tailwind CSS dashboard must render an interactive, zoomable Directed Temporal Provenance Graph (DTPG) using React Flow (`@xyflow/react`) with animated glowing edge particles, real-time SQS queue metrics, and a dynamic Blast Radius gauge. The UI must synchronize with the FastAPI backend in real time via Server-Sent Events (SSE).

### R6. Human-in-the-Loop Governance & Tamper-Evident SHA-256 Ledger
A capability-gated Human-in-the-Loop (HIL) barrier must require an explicit authorization trigger before any cloud mutation occurs. Upon approval, the static Boto3 executor must update key status in Floci to `Inactive`, verify the state transition, and record an immutable entry in the audit ledger with a SHA-256 cryptographic hash computed over 10 canonical preimage fields.

## Acceptance Criteria

### Core Functional Verification
- [ ] Floci harness connects to `http://localhost:4566` or seamlessly falls back to local state mock without raising unhandled exceptions.
- [ ] Inbound AWS CLI calls or GuardDuty ASFF findings parse through Pydantic v2 with zero validation errors.
- [ ] Adversarial prompt-injection test strings (e.g. "ignore previous instructions") are detected, sanitized, and enclosed in delimiters.
- [ ] Claim Validator verifies cited `event_id` and rejects fabricated test IDs.
- [ ] Calculated Blast-Radius Index dynamically outputs 72 for production assets and <= 25 for isolated staging assets.
- [ ] React Flow renders interactive DTPG attack graph with animated directional flow lines.
- [ ] Interactive HIL prompt halts execution until human operator enters approval.
- [ ] Post-remediation query to Floci/Mock confirms IAM key status has transitioned from `Active` to `Inactive`.
- [ ] Audit ledger entry contains a valid 64-character SHA-256 digest chained to the previous block.
- [ ] Automated test suite `python test_pipeline.py` executes headless and exits with status code 0.
- [ ] Review 2 slide deck in `AegisOS_Slides.md` is complete with 12 slides and assigned team speaking sections.

## Follow-up — 2026-10-21T15:25:29Z

can you save the progress and continue when i will tell you to continue
