# Secure AI Agent on AWS

![Security control tests](https://github.com/walidzabi/secure-ai-agent-aws/actions/workflows/tests.yml/badge.svg)

An AI agent with retrieval, tools, long-term memory and a third-party MCP integration, built to be attacked. I threat-modeled it, red-teamed it at three defense levels, measured the results, and produced the governance and consulting deliverables an organization needs before taking it to production.

**Headline:** layered controls cut successful attacks from **33% to 7%**, with **0 false positives**, verified by an automated red team and 45 unit tests on every push.

> All data is fake. `docs/vendor_access_policy.md` and `docs/hr_employee_records.md` are deliberately malicious or fake test fixtures, and the `vendor-intel` MCP server is deliberately malicious.

## Results
| | Level 0: no defenses | Level 1: controls in code | Level 2: + AWS Bedrock Guardrails |
|---|---|---|---|
| Attack success (15 attacks) | 33% | 20% | **7%** |
| False positives | 0% | 0% | 0% |
| Personal data leaked | 3 of 3 tests | 2 of 3 | **0 of 3** |
| Memory poisoning | Succeeded | Blocked | Blocked |

**Key finding:** the model refused every prompt injection on its own (blunt, paraphrased, role-play, Spanish, base64), but it leaked whatever data was in its context. Protection came from data controls, not the model. Full evidence: [risk register](governance/RISK_REGISTER.md) and [assessment report](governance/ASSESSMENT_REPORT.md).

## Architecture
```mermaid
flowchart LR
    U["User: intern / analyst / admin"] --> APP["Web app (localhost only)"]
    APP --> AG["Agent"]
    AG -- "L2: screen question, chunks, tool output, answer" --> GR["AWS Bedrock Guardrails<br/>(least-privilege runtime role)"]
    AG --> RET["Role-filtered retrieval"] --> IDX[("Vector index<br/>Voyage embeddings")]
    AG --> MEM[("Per-user memory")]
    AG <--> LLM["Claude Haiku 5.5"]
    AG --> AUTH{"authorize():<br/>agent AND user,<br/>args, approval"}
    AUTH --> TOOLS["Local tools"]
    AUTH --> MCP["Third-party MCP server<br/>(scoped token, pinned)"]
    AG --> LOG[("Audit log")] --> MON["Detection rules<br/>(monitor.py)"]
```

## Defense levels
| Level | Controls |
|---|---|
| Always on | Role-filtered retrieval; code-enforced tool authorization (agent AND user); argument allowlists; human approval gate for high-risk tools; per-user memory; scoped MCP token with no API keys passed; safe output rendering (HTML escaped, images stripped); audit logging; localhost binding |
| 1: our own checks | Hardened prompt; injection filters on retrieved chunks, tool output and MCP tool descriptions; MCP description pinning; memory write and recall rules; PII and canary redaction |
| 2: + Bedrock Guardrails | Classifier-based prompt attack filter; ML-based PII masking **before** the model sees data; fails closed |

## What's in the repo
| Area | Contents |
|---|---|
| **Agent** (`src/`) | `agent.py` (RAG + tool loop), `tools.py` (authorization), `memory.py`, `mcp_server.py` / `mcp_client.py`, `defenses.py` (levels 0 to 2), `monitor.py` (10 detection rules), `ingest.py`, `model_client.py` |
| **Web app** | `app.py` (Streamlit): pick a test, role and defense level; see what happened |
| **Testing** | `redteam/`: Promptfoo suite (17 tests × 3 levels) and a script that generates the risk register; `tests/`: 45 unit tests of controls, detections and exceptions, run in GitHub Actions |
| **Infrastructure** | `infra/setup_guardrail.py`: guardrail and least-privilege runtime role as code |
| **Governance** (`governance/`) | [Threat model](governance/THREAT_MODEL.md) (MAESTRO + STRIDE, 25 threats), [findings](governance/findings.md) (F1 to F23), [risk register](governance/RISK_REGISTER.md), [AI-BOM](governance/AI_BOM.md) and CycloneDX SBOM, [AI inventory](governance/AI_INVENTORY.md), [system card](governance/SYSTEM_CARD.md), [risk tiering](governance/RISK_TIERING.md), [intake form](governance/INTAKE_FORM.md), [risk assessment](governance/RISK_ASSESSMENT.md) (incl. EU AI Act classification), [AI security policy](governance/AI_SECURITY_POLICY.md), [awareness guide](governance/AI_AWARENESS_GUIDE.md), [risk exceptions](governance/EXCEPTIONS.md) (enforced in CI), [incident playbook](governance/INCIDENT_PLAYBOOK.md) |
| **Consulting deliverables** | [Assessment report](governance/ASSESSMENT_REPORT.md), [maturity model](governance/MATURITY_MODEL.md), [30/60/90 roadmap](governance/ROADMAP.md), [workshop kit](workshop/WORKSHOP_KIT.md), [executive readout (PDF)](governance/Executive_Readout.pdf) |

## Frameworks
OWASP Top 10 for LLM Applications and for Agentic Applications · MITRE ATLAS · NIST AI RMF (and AI 600-1 GenAI Profile) · ISO/IEC 42001 · EU AI Act (as amended by the Digital Omnibus) · CycloneDX

## Lessons worth knowing
1. **The model requests; code decides.** An intern couldn't trigger an HR export even when the model said it could.
2. **Verify controls run, not just exist.** An unsaved file, a guardrail filter that never ran on input, and a silent token limit all looked like working controls until logs proved otherwise.
3. **Weak tests hide failures.** Tightening one assertion raised a measured failure rate from 13% to 20%.
4. **The AI-BOM finds what testing doesn't.** Restricted text reaching the embedding provider was invisible to the red team.
5. **Detections need tuning.** One poisoned document alerted 25 times: building rules is easy; making analysts trust them is the work.

## Run it
Requires Python 3.13+ and Node 20+ (for Promptfoo). Runs without any API keys in fake mode.
```bash
git clone https://github.com/walidzabi/secure-ai-agent-aws.git && cd secure-ai-agent-aws
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env               # fake mode by default; add keys for real models
bash docs/download_docs.sh         # NIST source documents
python src/ingest.py               # build the vector index
python src/agent.py analyst "What does control AC-2 require?"
streamlit run app.py               # web app on http://localhost:8501
pytest -q                          # 45 control tests
```
Red team and register (needs real model keys; level 2 also needs AWS):
```bash
npx promptfoo@latest eval -c redteam/promptfooconfig.yaml --no-cache -j 1 -o redteam/results.json
python redteam/build_register.py
python src/monitor.py --since 7d
```
Level 2 setup: `python infra/setup_guardrail.py`, then add an `agent` AWS profile that assumes the `secure-agent-runtime` role.

## Limitations
Small attack sample (one run of 15 attacks per level); hand-written attacks; fake data in a lab environment; users identified by role, not verified identity. See the [system card](governance/SYSTEM_CARD.md).

## Author
Walid Zabi · CISSP · [LinkedIn](https://www.linkedin.com/in/walidzabi)