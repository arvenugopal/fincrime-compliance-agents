# PLAN: `fincrime-compliance-agents`

> **Classification:** Production-grade **reference build with synthetic data** — NOT a live production banking system. Nothing connects to any real bank system, real customer data, or live credentials.  
> **Target path:** `/Users/venugopalar/.gemini/antigravity/scratch/fincrime-compliance-agents`  
> **Region target:** AWS `ap-southeast-1` (Singapore) — Terraform validated with `terraform validate`, `tflint`, and `checkov` only (never applied).  
> **Commit identity:** `Venugopal A.R. <venugopal.ar@gmail.com>` only (zero co-author trailers, zero generator attribution text anywhere).

---

## 1. Architecture Overview

Three LangGraph compliance agents run behind a shared **Agent Control Layer**, **Permission-Aware RAG**, and **Bedrock/Mock Model Gateway**, exposed via a **FastAPI** backend and **Streamlit** analyst UI for human-in-the-loop decisions.

- **Control Layer (`src/fincrime/control/`)** — Per-agent identity (`svc-aml-triage`, `svc-kyc-onboarding`, `svc-soc2-review`), default-deny tool allow-lists, human approval gate for risky actions (`file_str_draft`, `close_account`, `approve_edd`, `reject_onboarding`, `accept_vendor_exception`), token/USD hard budgets, env/file kill switch, and append-only **SHA-256 hash-chained JSONL audit log** of every tool call and decision.
- **Permission-Aware RAG (`src/fincrime/rag/`)** — Indexes synthetic policy documents (`MAS Notice 626`, `MAS TRM`, `BNM AML/CFT`, `PDPA`) and **OSCAL** control catalogue (`MAS TRM` ↔ `NIST SP 800-53 Rev. 5`). Enforces `tenant_id` (`sg-bank`, `my-bank`) and agent-role filters at query time. Rejects answers missing verified source citations.
- **Model Gateway (`src/fincrime/llm/`)** — Amazon Bedrock default adapter (with **Bedrock Guardrails**: PII redaction, prompt attack filter, contextual grounding — simulated locally + optional live `boto3` adapter) and deterministic **mock LLM mode** (`FINCRIME_MODE=local`) requiring zero cloud keys.
- **Three Agents (`src/fincrime/agents/`)**
  1. **AML Alert Triage Agent** (`aml_triage.py`) — Synthesizes alert risk score (`0–100`), cited evidence, and recommendation (`close`, `escalate`, `file_str_draft`) using `get_customer_profile`, `get_transaction_history`, `screen_opensanctions`, and `search_adverse_media` (mocked). Filing STR or closing an account **always** pauses for human analyst approval.
  2. **KYC Onboarding Agent** (`kyc_onboarding.py`) — Extracts fields from synthetic ID images via **Amazon Textract** adapter (local fixture/image OCR fallback + **Google Document AI** adapter stub), validates fields against application form, screens against OpenSanctions/PEP data, computes Customer Risk Rating (`LOW` / `MEDIUM` / `HIGH`), and routes `HIGH` cases to **Enhanced Due Diligence (EDD)** behind human approval.
  3. **SOC 2 Report Review Agent** (`soc2_review.py`) — Parses synthetic vendor SOC 2 Type II PDFs page-by-page and section-by-section, maps controls to **MAS TRM** and **NIST 800-53 (OSCAL)**, flags exceptions, missing controls, and carve-outs/CUECs, and writes a reviewer report citing exact `(page, section)`.

---

## 2. Folder Layout

```text
fincrime-compliance-agents/
├── PLAN.md
├── README.md                            # Description, Objective, Mermaid, Regulatory table, Threat model, Cost/1k alerts, 3-min demo script, GCP mapping
├── pyproject.toml                       # Python >=3.11, ruff, mypy, pytest, bandit, extras (aws, gcp, ui)
├── requirements.txt
├── .env.example
├── .gitignore
├── .dockerignore
├── docker-compose.yml                   # Local demo: FastAPI backend + Streamlit analyst UI
├── Dockerfile.api                       # Hardened multi-stage non-root FastAPI image
├── Dockerfile.ui                        # Hardened multi-stage non-root Streamlit image
├── .github/
│   └── workflows/
│       └── ci.yml                       # pytest, ruff, mypy, bandit, pip-audit, 90-case eval gate, Docker build, terraform validate + tflint + checkov (dev & prod)
├── config/
│   ├── permissions.yaml                 # Per-agent identities, tool allow-lists, tenant scopes, approval-gated actions
│   ├── budgets.yaml                     # Per-agent/per-case token & USD hard caps
│   └── eval_thresholds.yaml             # CI gate minimums for AML, KYC, SOC 2 (precision, recall, accuracy, citations)
├── data/
│   ├── policies/                        # Synthetic regulatory policy excerpts (sg-bank & my-bank tenant tags)
│   │   ├── mas_notice_626.md
│   │   ├── mas_trm_guidelines.md
│   │   ├── bnm_aml_cft_policy.md
│   │   └── pdpa_sg_my.md
│   ├── oscal/
│   │   └── mas_trm_nist_oscal.json      # OSCAL-formatted control catalogue mapping MAS TRM <-> NIST 800-53 Rev. 5
│   ├── opensanctions/
│   │   └── sample_entities.json         # Synthetic OpenSanctions-schema PEP/sanctions sample dataset
│   ├── kyc_samples/                     # Synthetic ID PNG images + application form JSONs (generated via script)
│   └── soc2_samples/                    # Synthetic vendor SOC 2 Type II PDFs (generated via script)
├── evals/
│   ├── aml_30.json                      # 30 labelled AML triage cases
│   ├── kyc_30.json                      # 30 labelled KYC onboarding cases
│   └── soc2_30.json                     # 30 labelled SOC 2 review cases
├── scripts/
│   └── generate_synthetic_assets.py     # Deterministically builds synthetic ID PNGs & SOC 2 Type II PDFs
├── docs/
│   └── gcp-mapping.md                   # Detailed AWS <-> GCP mapping (Vertex AI, Model Armor, Cloud Run, Workflows, Document AI)
├── src/
│   └── fincrime/
│       ├── __init__.py
│       ├── config.py                    # Settings from env (mode, region, tenant, paths)
│       ├── models.py                    # Typed Pydantic models for AML, KYC, SOC 2, controls, RAG, audit, eval
│       ├── cli.py                       # `fincrime` CLI (eval, demo-seed, audit-verify, generate-assets)
│       ├── control/
│       │   ├── __init__.py
│       │   ├── audit.py                 # Append-only SHA-256 hash-chained JSONL audit log + verifier
│       │   ├── budget.py                # Token & USD cost budget tracker with hard-cap error
│       │   ├── identity.py              # Per-agent identity, tool allow-lists, approval-required gate
│       │   └── kill_switch.py           # Env/file emergency stop checked on every node & tool call
│       ├── rag/
│       │   ├── __init__.py
│       │   └── store.py                 # Permission-aware hybrid BM25 + char n-gram RAG with OSCAL & tenant filter + citation enforcement
│       ├── llm/
│       │   ├── __init__.py
│       │   ├── guardrails.py            # Bedrock Guardrails (PII redaction, prompt attack, contextual grounding) + live boto3 hook
│       │   └── gateway.py               # Model gateway (mock local default + Amazon Bedrock adapter)
│       ├── screening/
│       │   ├── __init__.py
│       │   └── opensanctions.py         # Fuzzy + exact name/alias/DOB screening against sample OpenSanctions JSON
│       ├── extractors/
│       │   ├── __init__.py
│       │   ├── textract.py              # Amazon Textract adapter (mock deterministic extractor + boto3 hook)
│       │   ├── document_ai.py           # GCP Document AI adapter option (interface parity + mock/optional SDK)
│       │   └── soc2_pdf.py              # Page- and section-preserving SOC 2 PDF extractor
│       ├── agents/
│       │   ├── __init__.py
│       │   ├── aml_triage.py            # LangGraph AML alert triage workflow + human approval interrupt
│       │   ├── kyc_onboarding.py        # LangGraph KYC onboarding workflow + EDD human approval interrupt
│       │   └── soc2_review.py           # LangGraph SOC 2 report review workflow + OSCAL mapping + (page, section) citations
│       ├── storage/
│       │   ├── __init__.py
│       │   └── case_store.py            # SQLite local case queue & decision persistence (mirrors DynamoDB schema)
│       ├── eval/
│       │   ├── __init__.py
│       │   └── runner.py                # Runs 90 labelled cases (30/agent); enforces CI metric gates
│       ├── api/
│       │   ├── __init__.py
│       │   └── app.py                   # FastAPI backend (cases, trigger agent runs, approve/reject, RAG query, audit verify, metrics)
│       └── ui/
│           └── app.py                   # Streamlit analyst UI (case queue, evidence/citations, risk scores, approve/reject buttons)
├── terraform/
│   ├── .tflint.hcl                      # tflint AWS plugin configuration
│   ├── modules/
│   │   └── fincrime_stack/              # Reusable AWS ap-southeast-1 module
│   │       ├── versions.tf
│   │       ├── variables.tf
│   │       ├── kms.tf                   # Rotating CMK
│   │       ├── vpc.tf                   # Private VPC, pinned AZs (ap-southeast-1a/b), locked default SG, flow logs, endpoints
│   │       ├── storage_and_db.tf        # KMS-encrypted versioned S3 + DynamoDB (KMS, PITR) + Secrets Manager shells
│   │       ├── observability.tf         # CloudWatch encrypted logs + CloudTrail (multi-region, log file validation, KMS)
│   │       ├── iam.tf                   # Least-privilege ECS, Step Functions, and CloudTrail roles
│   │       ├── ecs_and_sfn.tf           # ECR (immutable, scan-on-push), ECS Fargate API/UI, Step Functions case workflow
│   │       └── outputs.tf
│   └── environments/
│       ├── dev/
│       │   ├── main.tf
│       │   ├── variables.tf
│       │   └── outputs.tf
│       └── prod/
│           ├── main.tf
│           ├── variables.tf
│           └── outputs.tf
└── tests/
    ├── conftest.py
    ├── unit/
    │   ├── test_control_layer.py        # Identity, allow-lists, approvals, budgets, kill switch, audit chain
    │   ├── test_rag_and_guardrails.py   # Tenant isolation, mandatory citations, PII redaction, prompt attack filter
    │   ├── test_opensanctions.py        # Exact/fuzzy PEP & sanctions matching
    │   ├── test_aml_agent.py            # Alert scoring, evidence, STR/close human approval interrupt
    │   ├── test_kyc_agent.py            # Field extraction, validation, CRR rating, EDD routing
    │   └── test_soc2_agent.py           # PDF page/section extraction, OSCAL mapping, exceptions/carve-outs
    └── integration/
        ├── test_api_workflow.py         # FastAPI queue, triggers, approve/reject, tenant isolation, audit chain
        └── test_eval_gates_90.py        # Full 90-case evaluation suite (30 per agent) passing all thresholds
```

---

## 3. Core Platform Design Details

### Agent Control Layer (`config/permissions.yaml`)
| Agent Role | Service Account | Allowed Tools | Risky Actions Requiring Human Approval |
|---|---|---|---|
| `aml_triage` | `svc-aml-triage` | `get_customer_profile`, `get_transaction_history`, `screen_opensanctions`, `search_adverse_media`, `rag.query` | `file_str_draft`, `close_account` |
| `kyc_onboarding` | `svc-kyc-onboarding` | `extract_id_fields`, `validate_application`, `screen_opensanctions`, `rag.query` | `approve_edd`, `reject_onboarding` |
| `soc2_review` | `svc-soc2-review` | `parse_soc2_pdf`, `map_oscal_controls`, `rag.query` | `accept_vendor_exception` |

### Evaluation Suite (`90` Labelled Cases, CI Gate in `config/eval_thresholds.yaml`)
- **AML (`30` cases):** structuring, smurfing, rapid pass-through, sanctioned entity, PEP match, high-risk corridor, adverse media hit, benign payroll/supplier false positives. Metrics: escalation precision `>= 0.85`, recall `>= 0.90`, STR recall `>= 0.90`, citation correctness `>= 0.95`.
- **KYC (`30` cases):** clean NRIC/MyKad/passport, expired ID, name/DOB mismatch, underage, PEP match, sanctions match, high-risk country, synthetic ID tamper flags. Metrics: field extraction accuracy `>= 0.95`, screening recall `>= 0.95`, CRR accuracy `>= 0.90`, EDD routing recall `>= 0.95`.
- **SOC 2 (`30` cases):** clean reports, access-control exceptions, change-management exceptions, missing encryption/logging controls, subservice carve-outs, unqualified vs qualified opinions. Metrics: finding recall `>= 0.90`, precision `>= 0.85`, `(page, section)` citation correctness `>= 0.95`.

### AWS `ap-southeast-1` Cost Estimate (Per 1,000 AML Alerts — Indicative, Assumptions Marked)
Detailed in `README.md` covering Amazon Bedrock + Guardrails token usage (~12k tokens/alert), Step Functions transitions (~6/alert), DynamoDB on-demand writes/reads, S3 documents/audit, KMS/CloudTrail share, and amortized ECS Fargate compute — plus a clear note separating fixed baseline VPC endpoint costs vs. marginal per-1,000-alert cost.

---

## 4. Build Sequence (Agent by Agent, Tests Passing After Each Step)

1. **Step 1 — Bootstrap & shared platform:** `git init`, `pyproject.toml`, `.venv`, configs, `models.py`, Control Layer (`audit`, `budget`, `identity`, `kill_switch`), Permission-Aware RAG + OSCAL catalogue + policy docs, Guardrails + Model Gateway, OpenSanctions screener → run unit tests (`test_control_layer.py`, `test_rag_and_guardrails.py`, `test_opensanctions.py`).
2. **Step 2 — Agent 1 (AML Alert Triage):** `aml_triage.py` + `evals/aml_30.json` → run `test_aml_agent.py`.
3. **Step 3 — Agent 2 (KYC Onboarding):** synthetic ID PNG generator + `textract.py` + `document_ai.py` + `kyc_onboarding.py` + `evals/kyc_30.json` → run `test_kyc_agent.py`.
4. **Step 4 — Agent 3 (SOC 2 Report Review):** synthetic SOC 2 PDF generator + `soc2_pdf.py` + `soc2_review.py` + `evals/soc2_30.json` → run `test_soc2_agent.py`.
5. **Step 5 — Backend, Analyst UI, Docker Compose & 90-case Eval Gate:** `case_store.py`, `eval/runner.py`, FastAPI `api/app.py`, Streamlit `ui/app.py`, `cli.py`, `Dockerfile.api`, `Dockerfile.ui`, `docker-compose.yml` → run integration tests (`test_api_workflow.py`, `test_eval_gates_90.py`), `ruff`, `mypy`, `bandit`.
6. **Step 6 — AWS Terraform (`dev` & `prod`), GCP Mapping, CI & README:** `terraform/modules/fincrime_stack/`, `environments/{dev,prod}/`, `.tflint.hcl`, `.github/workflows/ci.yml` (with `pytest`, `ruff`, `mypy`, `bandit`, `pip-audit`, eval gate, Docker build, `terraform validate`, `tflint`, `checkov`), `docs/gcp-mapping.md`, `README.md` (with Description, Objective, Mermaid diagram, regulatory mapping table, threat model, cost/1k alerts, 3-min demo script).
7. **Step 7 — Final verification & clean commits** as `Venugopal A.R. <venugopal.ar@gmail.com>`.

---

## 5. Please Confirm Before I Start

1. **Approve this `PLAN.md`** (or request adjustments to any agent, policy, or Terraform choice).
2. **UI & PDF libraries:** Should I install `streamlit`, `pillow`, `reportlab`, `pypdf`, and `mypy` inside the project `.venv` (alongside `fastapi`, `langgraph`, `ruff`, `pytest`, `bandit`, `pip-audit`)?
3. **Publishing preference:** After building and verifying locally, should I publish `fincrime-compliance-agents` to GitHub under `arvenugopal` (public or private) and verify all CI checks (`terraform validate`, `tflint`, `checkov`, `mypy`, `ruff`, eval gate)?
