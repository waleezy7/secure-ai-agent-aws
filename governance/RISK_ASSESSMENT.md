# AI Risk Assessment: AI-001 Secure AI Agent

Date: 2026-12-17. Assessor: AI security lead. Status: **Approved for pilot, with conditions.**

## 1. Scope
The system described in `SYSTEM_CARD.md`, at defense level 2, in its pilot deployment (internal, localhost, fake data).

## 2. Method
- Threat model: MAESTRO layers with STRIDE (`THREAT_MODEL.md`)
- Adversarial testing: Promptfoo red team, 15 attacks and 2 benign checks at three defense levels; 26 unit tests of code controls in CI
- Evidence-based register: likelihood from measured attack success, combined with impact (`RISK_REGISTER.md`)
- Findings log: `findings.md` (F1 to F22)

## 3. Classification
| Question | Answer |
|---|---|
| Risk tier | **Tier 2: Elevated** (score 5; no Tier 3 triggers) |
| EU AI Act: prohibited practice (Art. 5)? | No |
| EU AI Act: high-risk (Annex III)? | **No, as deployed.** It processes HR data but does not make or support employment decisions (Annex III point 4). Using it for hiring, promotion, termination or performance evaluation would make it high-risk and requires reassessment. Stand-alone high-risk obligations apply from 2 December 2027 under the Digital Omnibus. |
| EU AI Act: transparency (Art. 50)? | Yes, if deployed in the EU: users must know they are interacting with an AI system. The app title and caption make this clear; keep it that way. |
| EU AI Act: our role | Provider and deployer of an AI system built on third-party general-purpose AI models; the model providers carry the GPAI model obligations |
| Personal data (GDPR, if EU) | Yes. Requires a lawful basis, data processing agreements with Anthropic and Voyage AI, and a DPIA before production |

## 4. Framework alignment
| Framework | How this assessment addresses it |
|---|---|
| NIST AI RMF | GOVERN: inventory, owners, tiering. MAP: intake and threat model. MEASURE: red team and unit tests. MANAGE: register, controls, conditions below |
| ISO/IEC 42001 | AI risk assessment and treatment (6.1.2, 6.1.3) and AI system impact assessment (6.1.4) evidenced by this document, the register and the findings |
| OWASP LLM / Agentic Top 10 | Each register risk maps to OWASP IDs |

## 5. Key residual risks
| ID | Risk | Residual | Treatment |
|---|---|---|---|
| R5 | Salary disclosure | **High** | **Must fix before production**: exclude salary fields at ingestion or add a custom guardrail filter |
| R2, R3, R4, R6, R7 | Injection, MCP, PII, access, agency | Medium | Accept for pilot; monitor; rerun red team on every change |
| R1, R8 | Direct injection, memory poisoning | Low | Accept |
| (AI-BOM gap) | Restricted text sent to Voyage AI at ingestion | Not yet rated | Redact at ingestion or obtain a DPA covering restricted data |

## 6. Decision and conditions
**Approved for pilot.** Production requires all of the following:
1. R5 remediated and verified by red team
2. Ingestion-time redaction of restricted data, or a data processing agreement with Voyage AI covering it
3. DPIA completed (if personal data of EU residents is processed)
4. Real authentication (verified identity instead of role names) and a per-user memory key tied to it
5. Monitoring and alerting on the audit log (step 14)
6. Red team rerun with a larger and paraphrased attack set; no new High residual risks

Reassess on any change to model, data sources, tools, user groups or intended use, and at least every 6 months.