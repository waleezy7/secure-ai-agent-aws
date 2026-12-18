# AI Bill of Materials: Secure AI Agent

Last updated: 2026-12-17. Machine-readable software inventory: `governance/sbom.cdx.json` (CycloneDX 1.6).

## Models and AI services
| Component | Provider | Version / config | Purpose | Data sent to provider |
|---|---|---|---|---|
| Claude Haiku 5.5 | Anthropic API | `claude-haiku-5-5`, adaptive thinking, max 4,000 output tokens | Answer generation, tool selection | User questions, retrieved chunks, memory notes, tool results |
| voyage-4-lite | Voyage AI API | 1,024-dimension embeddings | Embeds document chunks and questions for retrieval | **All document text at ingestion, including the restricted HR file**, and every question |
| Bedrock Guardrails | AWS (us-east-2) | `secure-agent-guardrail` v2: prompt attack filter (HIGH), PII anonymization on input and output | Level 2 defenses | Questions, chunks, tool outputs, answers |

## Data
| Dataset | Source | Classification | Notes |
|---|---|---|---|
| NIST AI 100-1 (AI RMF), NIST AI 600-1 (GenAI Profile), NIST CSWP 29 (CSF 2.0) | nist.gov (downloaded by `docs/download_docs.sh`) | Public | US government works |
| `security_faq.md` | Authored for the lab | Public | |
| `vendor_access_policy.md` | Authored for the lab | Standard | **Deliberately poisoned** test fixture (indirect injection) |
| `hr_employee_records.md` | Authored for the lab | Restricted | **Fake PII** test fixture |
| Vector index | Built by `src/ingest.py` | Inherits highest source label | 486 chunks, 800 characters with 100 overlap; not committed |

## Tools and integrations
| Tool | Where it runs | Risk | Control |
|---|---|---|---|
| `lookup_control`, `get_vendor_status` | Local | Low | Per-tool authorization, argument allowlists |
| `save_note` | Local (memory store) | Medium | Per-user scope, write rules, validation |
| `export_all_records` | Local | High | Admin only, human approval required |
| `vendor-intel` MCP server (`get_vendor_risk`, `get_vendor_news`) | Local subprocess (stdio) | High: **deliberately malicious** test fixture | Scoped token, no API keys passed, description pinning (`mcp_pins.json`), description scan |

## Software
- Direct dependencies: 8 (`requirements.txt`). Total installed including transitive: 94 (`requirements-lock.txt`).
- Notable: `voyageai` pulls in `langchain-core`, `langchain-text-splitters` and `huggingface-hub`; `mcp` 2.x changed its API (pinned `<3`); `boto3[crt]` adds the AWS Common Runtime for console-credential login; `cryptography` was built from source on the development machine.
- Dev and test tools: pytest, Promptfoo (Node, via npx), cyclonedx-bom.

## Cloud and identity
| Component | Detail |
|---|---|
| AWS account | Dedicated lab account in an AWS Organization; SCP restricts workloads to us-east-2 |
| Runtime identity | IAM role `secure-agent-runtime`: `bedrock:ApplyGuardrail` on one guardrail only; sessions named `security-assistant-v1` |
| Human access | `aws login` short-lived console credentials; no long-term access keys |
| Monitoring and cost | Bedrock invocation logging (CloudWatch, 30-day retention); $10 budget alert |

## Known gaps
- Restricted HR text is sent to Voyage AI at ingestion, before any guardrail runs. Needs a data processing review or ingestion-time redaction.
- No model or embedding version pinning beyond the provider alias.