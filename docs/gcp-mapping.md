# GCP Architecture Mapping (`asia-southeast1` — Singapore)

This reference build defaults to **AWS (`ap-southeast-1`, Singapore)**. For banks operating on Google Cloud, each component maps cleanly 1:1 without changing the LangGraph agent logic, OSCAL catalogue, or control layer:

| Capability | AWS (`ap-southeast-1`) | Google Cloud (`asia-southeast1`) | Code Touchpoint |
|---|---|---|---|
| **LLM Inference** | Amazon Bedrock | **Vertex AI** (Gemini / Claude on Vertex) | `src/fincrime/llm/gateway.py` |
| **Guardrails (PII, Prompt Attack, Grounding)** | Amazon Bedrock Guardrails | **Model Armor** | `src/fincrime/llm/gateway.py` |
| **ID Document OCR / Extraction** | Amazon Textract | **Document AI** (Identity Processor) | `src/fincrime/extractors/documents.py` (`DocumentAIExtractor`) |
| **Agent Hosting / API & UI** | ECS Fargate (or Bedrock AgentCore) | **Cloud Run** (private ingress, VPC connector) | `Dockerfile.api`, `Dockerfile.ui` |
| **Case Approval Workflow** | AWS Step Functions | **Cloud Workflows** (callback/pause for analyst decision) | `terraform/modules/fincrime_stack/ecs_and_sfn.tf` |
| **Case Queue / Metadata Store** | Amazon DynamoDB (KMS + PITR) | **Firestore** (or Cloud SQL PostgreSQL) | `src/fincrime/storage/case_store.py` |
| **Documents & Reports Storage** | Amazon S3 (KMS + versioning) | **Cloud Storage** (CMEK + object versioning) | `storage_and_db.tf` |
| **Encryption Key Management** | AWS KMS (rotating CMK) | **Cloud KMS** (automatic rotation) | `kms.tf` |
| **Audit & API Logging** | AWS CloudTrail + CloudWatch Logs | **Cloud Audit Logs** + Cloud Logging | `observability.tf` |
| **Secrets** | AWS Secrets Manager | **Secret Manager** | `storage_and_db.tf` |

### Key Implementation Notes for GCP Migration
- Swap `TextractExtractor` for `DocumentAIExtractor` inside `KYCOnboardingAgent`.
- Route `ModelGateway` calls through Vertex AI endpoint with Model Armor templates enforcing SG NRIC/MyKad/email redaction and prompt-injection blocking.
- Configure `asia-southeast1` residency constraints to keep SG/MY customer data inside regional boundaries in line with MAS TRM and PDPA controls.
