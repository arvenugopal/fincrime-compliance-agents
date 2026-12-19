# fincrime-compliance-agents

> **DISCLAIMER:** This repository is a **reference build with synthetic data only** — **not** a production banking system. Nothing touches real bank systems, real customer records, or real credentials. All OpenSanctions records, ID images, SOC 2 Type II PDFs, and policy excerpts are synthetic fixtures.

## Description

**`fincrime-compliance-agents`** is a reference implementation of three LangGraph-powered compliance agents designed for **Singapore and Malaysia banks**, operating behind a shared **Agent Control Layer**, **permission-aware RAG** (including an OSCAL control catalogue), and **Amazon Bedrock + Bedrock Guardrails** (with an offline mock LLM mode requiring zero cloud keys):

1. **AML Alert Triage Agent** — ingests synthetic transaction-monitoring alerts, calls customer profile, transaction history, OpenSanctions-format screening, and mocked adverse media tools, outputs a risk score (`0–100`), cited evidence, and recommended action (`close`, `escalate`, `file_str_draft`). **Filing an STR or closing an account always requires human analyst approval.**
2. **KYC Onboarding Agent** — extracts fields from synthetic ID images (NRIC / MyKad / Passport) via an **Amazon Textract** adapter (with **GCP Document AI** option), validates fields against application forms, runs OpenSanctions/PEP screening, computes Customer Risk Rating (`LOW` / `MEDIUM` / `HIGH`), and routes `HIGH`-risk cases to **Enhanced Due Diligence (EDD)** behind human approval.
3. **SOC 2 Report Review Agent** — parses synthetic vendor SOC 2 Type II PDFs page-by-page, maps findings to **MAS TRM Guidelines** and **NIST SP 800-53 Rev. 5 via OSCAL**, flags exceptions, missing controls, and subservice carve-outs, and produces a reviewer report citing exact `(page, section)`.

## Objective

Demonstrate how financial-crime and third-party risk teams in MAS- and BNM-regulated banks can adopt agentic AI safely by separating **probabilistic drafting** from **deterministic governance**:

- Per-agent least-privilege identities, default-deny tool allow-lists, token/USD budgets, kill switch, and a **SHA-256 hash-chained audit log** of every tool call and human decision.
- Tenant-isolated (`sg-bank` vs. `my-bank`) RAG with **mandatory citations on every answer**.
- Redaction of SG NRIC, MY MyKad, and email patterns + prompt-attack and contextual-grounding filtering via Bedrock Guardrails.
- **90 labelled evaluation cases (`30` per agent)** enforced as a fail-closed CI release gate.

---

## Architecture Diagram

```mermaid
flowchart TB
    UI["Streamlit Analyst Console (Case Queue, Evidence, Approve/Reject)"] --> API["FastAPI Backend"]
    API --> CTRL["Agent Control Layer (Identity, Allow-Lists, Budgets, Kill Switch, Hash-Chained Audit)"]

    subgraph AGENTS["LangGraph Compliance Agents"]
        AML["1. AML Alert Triage Agent"]
        KYC["2. KYC Onboarding Agent"]
        SOC2["3. SOC 2 Report Review Agent"]
    end

    API --> CTRL --> AGENTS
    AML --> OS["OpenSanctions Screener (Synthetic JSON)"]
    KYC --> OS
    KYC --> OCR["Amazon Textract Adapter (GCP Document AI Option)"]
    SOC2 --> PDF["SOC 2 PDF Parser (page, section)"]
    AGENTS --> RAG["Permission-Aware RAG (sg-bank / my-bank + OSCAL Catalogue)"]
    AGENTS --> GW["Model Gateway (Amazon Bedrock + Guardrails / Local Mock)"]
    API --> DB["SQLite (Local) / DynamoDB (AWS ap-southeast-1)"]
    API --> HITL["Mandatory Human Approval Gate (STR, Closure, EDD, Vendor Exception)"]
```

---

## Regulatory Mapping Table

| Regulation / Standard | Jurisdiction | Key Requirement Addressed | Implementation in Repo |
|---|---|---|---|
| **MAS Notice 626 (AML/CFT)** | Singapore | CDD/ID verification, EDD for PEPs/high-risk, ongoing transaction monitoring, STR drafting to STRO | `aml_triage.py`, `kyc_onboarding.py`, `data/policies/mas_notice_626.md`, mandatory human approval |
| **MAS TRM Guidelines** | Singapore | Access control, change management, encryption, logging, third-party SOC 2 oversight & carve-outs | `soc2_review.py`, `data/oscal/mas_trm_nist_oscal.json`, KMS/CloudTrail Terraform |
| **BNM AML/CFT Policy Document** | Malaysia | MyKad/Passport CDD, UNSCR/PEP screening, EDD, STR escalation to FIED | `kyc_onboarding.py`, `aml_triage.py`, `data/policies/bnm_aml_cft_policy.md` |
| **PDPA (SG 2012 & MY 2010)** | SG / MY | Data minimization, PII masking before inference, purpose limitation, tenant isolation | `BedrockGuardrails` (NRIC/MyKad/email redaction), `PermissionAwareRAG` (`sg-bank` / `my-bank`) |

---

## Threat Model

| Threat | Impact | Mitigation |
|---|---|---|
| **Cross-tenant data leakage (`sg-bank` ↔ `my-bank`)** | Regulatory breach (PDPA / banking secrecy) | Tenant filtering in `PermissionAwareRAG`, `ControlLayer.authorize_analyst_decision`, and case queue queries |
| **Autonomous STR filing / account closure / EDD bypass** | Erroneous regulatory filing or unfair de-risking | Hard `requires_human_approval` flag + RBAC approver check (`jun-auditor` read-only denied `403`) |
| **Prompt injection via alerts, PDFs, or notes** | Control bypass or unauthorized tool call | Bedrock Guardrails prompt-attack filter + strict per-agent tool allow-lists |
| **PII leakage to model prompts or logs** | PDPA non-compliance | Redaction of SG NRIC, MY MyKad, and email strings inside `ModelGateway` / `BedrockGuardrails` |
| **Hallucinated or uncited compliance advice** | Unauditable decisions | `PermissionAwareRAG.require_citations` + contextual grounding check + 90-case eval gate |
| **Audit tampering / repudiation** | Failed MAS/BNM examination | Append-only SHA-256 hash-chained `audit.jsonl` + AWS CloudTrail log-file validation |
| **Runaway token spend / loop** | Cost spike | Per-agent token/USD hard caps (`config/budgets.yaml`) + env/file kill switch |

---

## Cost Estimate per 1,000 AML Alerts (`ap-southeast-1`, Indicative)

> **Assumptions:** On-demand AWS Singapore (`ap-southeast-1`) pricing; ~12,000 input + ~1,500 output tokens per AML alert on Bedrock Claude 3.5 Sonnet class; ~10% alerts routed to KYC/Textract follow-up omitted from marginal AML total; existing bank VPC endpoints shared.

| Component | Usage per 1,000 Alerts | Est. Marginal Cost (USD) |
|---|---|---|
| **Amazon Bedrock (LLM inference)** | 12M input + 1.5M output tokens | `~$58.50` (`$3/M` in, `$15/M` out class) |
| **Amazon Bedrock Guardrails** | ~15k text units (input + output checks) | `~$11.25` |
| **AWS Step Functions (Standard)** | ~6,000 state transitions | `~$0.15` |
| **Amazon DynamoDB (on-demand)** | ~4,000 writes / ~6,000 reads | `< $0.05` |
| **Amazon S3 + KMS + CloudTrail** | ~50 MB evidence/audit artifacts + API calls | `~$0.20` |
| **ECS Fargate compute (amortized)** | Burst/task share (`0.5 vCPU`, `1 GiB`) | `~$0.80` |
| **Estimated total per 1,000 alerts** | **Marginal variable cost** | **`~$71 / 1,000 alerts` (`~$0.07 / alert`)** |

*Note:* Routing low-risk enrichment steps to a smaller model tier drops marginal cost to `~$12–$20 / 1,000 alerts`. Standalone VPC interface endpoints add `~$58/mo` fixed baseline if not shared across the bank's hub VPC.

---

## 3-Minute Demo Script

```bash
# 1. Start FastAPI backend + Streamlit analyst console locally (no cloud keys needed)
docker compose up --build

# 2. In a second terminal, seed 3 synthetic cases (SG AML sanctions hit, MY KYC PEP, SG SOC 2 PDF)
.venv/bin/python -m fincrime.cli seed-demo --api-url http://127.0.0.1:8000

# 3. Open the Analyst UI at http://localhost:8501
#    - Switch tenant to sg-bank: inspect the AML alert (risk score 100, OpenSanctions match, MAS Notice 626 citations).
#    - Try approving as jun-auditor (denied 403 — read-only) or hafiz-my (denied 403 — cross-tenant).
#    - Approve as priya-sg -> case transitions to APPROVED.
#    - Switch tenant to my-bank: inspect the KYC MyKad PEP case routed to EDD.
#    - Open the SOC 2 CloudPay Asia PDF review: see exceptions, missing controls & carve-outs with exact (page, section) citations.
#    - Click "Verify Hash-Chained Audit Log" in the sidebar -> valid: true.

# 4. Run the 90-case evaluation CI gate (30 AML, 30 KYC, 30 SOC 2)
.venv/bin/python -m fincrime.cli eval
```

### Option B: Local Python (No Docker Required)

```bash
# Ensure dependencies are installed in .venv
.venv/bin/pip install -e ".[dev]"

# Terminal 1 — FastAPI backend
.venv/bin/uvicorn fincrime.api.app:app --port 8000

# Terminal 2 — Streamlit Analyst Console (http://localhost:8501)
.venv/bin/streamlit run src/fincrime/ui/app.py

# Terminal 3 — Seed synthetic SG/MY demo cases & run 90-case eval gate
.venv/bin/python -m fincrime.cli seed-demo --api-url http://127.0.0.1:8000
.venv/bin/python -m fincrime.cli eval
```

---

## GCP Mapping

See [docs/gcp-mapping.md](docs/gcp-mapping.md) for the full component mapping (**Vertex AI + Model Armor**, **Cloud Run**, **Cloud Workflows**, **Document AI**, Firestore, Cloud Storage, Cloud KMS, Cloud Audit Logs, Secret Manager in `asia-southeast1`).

## Local Verification & Terraform Validation

```bash
.venv/bin/ruff check src tests
.venv/bin/mypy src/fincrime
.venv/bin/bandit -r src -ll
.venv/bin/pytest -v
.venv/bin/python -m fincrime.cli eval
```

AWS Terraform under `terraform/modules/fincrime_stack/` and `terraform/environments/{dev,prod}/` targets `ap-southeast-1` and is validated in GitHub Actions with `terraform fmt -check`, `terraform validate`, `tflint`, and `checkov` (**never applied**).
