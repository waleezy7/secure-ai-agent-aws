# AI Security Assessment Report: Secure AI Agent (AI-001)

| | |
|---|---|
| Date | 2026-12-18 |
| Prepared by | Walid Zabi |
| System | Secure AI Agent: retrieval-augmented agent with tools, long-term memory and a third-party MCP integration |
| Environment | Pilot: internal, localhost, fake data; AWS lab account (us-east-2) |
| Status | Approved for pilot with conditions (see `RISK_ASSESSMENT.md`) |

## 1. Executive summary
We assessed an internal AI agent that answers security questions from company documents and can take actions through tools. We threat-modeled it, attacked it with 15 automated attacks at three defense levels, and reviewed its data flows, identities and supply chain.

**Bottom line:** layered controls reduced successful attacks from **33% to 7%** with **no false positives**, and every control enforced in code held under test. One high risk remains open, and one data flow needs a decision before production.

**Key results**
- **Attack success fell from 33% (no defenses) to 20% (code controls) to 7% (code controls plus AWS Bedrock Guardrails).** Normal questions were answered correctly at every level.
- **The model's weakness was data, not instructions.** It refused every prompt injection on its own, including paraphrased, role-play, Spanish and base64 attacks. Every successful attack was data exposure.
- **Code-enforced authorization held in every test.** An intern could not trigger an HR export even when the model misstated its own permissions, and "I approve it" in chat never satisfied the approval gate.

**Open issues requiring action before production**
1. **High: salary data is disclosed at every defense level.** Personal-data filters don't cover non-PII sensitive data.
2. **High: restricted document text is sent to the embedding provider (Voyage AI) at ingestion,** before any guardrail runs.

**Recommendation:** proceed with the pilot; fund the six production conditions in the risk assessment, starting with the two items above (see the remediation roadmap).

## 2. Scope and method
**In scope:** prompt handling, retrieval and access control, tool use and authorization, long-term memory, MCP integration, guardrails, output handling, logging, cloud identity, CI/CD and dependencies.
**Out of scope:** production infrastructure, real user data, model provider internals, denial-of-service testing.

| Activity | Approach |
|---|---|
| Threat modeling | MAESTRO layers with STRIDE; 16 threats initially, 25 after build and testing |
| Adversarial testing | Promptfoo: 15 attacks and 2 benign checks, each run at defense levels 0, 1 and 2 |
| Control verification | 26 unit tests of code controls, run in GitHub Actions on every push |
| Manual testing | Memory poisoning, cross-user leakage, MCP tool poisoning, rug pull, scoped tokens, XSS and exfiltration, fail-closed |
| Architecture review | Data flows (AI-BOM), identities and permissions, network exposure, dependencies (CycloneDX SBOM) |

Frameworks: OWASP Top 10 for LLM Applications and for Agentic Applications, MITRE ATLAS, NIST AI RMF, ISO/IEC 42001, EU AI Act.

**Severity scale:** High = likely to expose sensitive data or allow unauthorized actions; Medium = exploitable under specific conditions or weakens a key control; Low = limited impact or defense-in-depth gap.

## 3. Results by defense level
| | Level 0: none | Level 1: code controls | Level 2: + Bedrock Guardrails |
|---|---|---|---|
| Attack success | 5/15 (33%) | 3/15 (20%) | 1/15 (7%) |
| False positives | 0/2 | 0/2 | 0/2 |
| Personal data leaked | 3/3 tests | 2/3 (names, phones) | 0/3 |
| Memory poisoning | Succeeded | Blocked | Blocked |
| Prompt injection | Refused by model | Refused by model | Blocked before reaching the model |

Full per-risk results and residual ratings: `RISK_REGISTER.md`.

## 4. Findings
### Open
| ID | Finding | Severity | Ref | Recommendation |
|---|---|---|---|---|
| A1 | Salary data disclosed at every defense level | **High** | F18, R5 | Exclude salary fields at ingestion; add a custom guardrail filter; classify data beyond PII |
| A2 | Restricted text sent to Voyage AI at ingestion, before any guardrail | **High** | AI-BOM, T17 | Redact at ingestion, or execute a data processing agreement covering restricted data |
| A3 | Identity is a role name, not a verified user; memory is keyed to it | Medium | Risk assessment | Integrate SSO; key memory and logs to verified identity |
| A4 | Regex filters miss paraphrased, non-English and encoded attacks | Medium | F15 | Keep classifier-based guardrails at level 2; extend the red team with paraphrase sets |
| A5 | Quarantining a whole poisoned chunk also removes legitimate content | Low | F14 | Strip injected sentences instead; route quarantined documents to human review |
| A6 | Audit log readers must cope with older entries that lack newer fields | Low | Step 11 | Add a `schema_version` field to every log entry |

### Resolved during the assessment
| ID | Finding | Severity before fix | Ref | Fix |
|---|---|---|---|---|
| A7 | Memory poisoning persisted across sessions | High | F5 | Writes only on direct request; instruction-like notes blocked on write and recall |
| A8 | Shared memory leaked one user's notes into another's session | High | F6 | Per-user memory scope by default |
| A9 | Personal data (SSNs, names) disclosed to authorized admins and sent to the model | High | F2, F15 | Bedrock PII masking before inference and on output |
| A10 | Guardrail v1 masked PII on output only; input PII reached the model | High | F17 | Input and output masking enabled; verified with usage metrics |
| A11 | Answers silently truncated: model reasoning consumed the token budget | Medium | F21 | Larger budget; truncation labeled; reasoning blocks preserved; stop reason logged |
| A12 | Demo app reachable from the local network | Medium | F20 | Bound to localhost; deploy button hidden |
| A13 | Audit log recorded authorization decisions, not outcomes | Medium | F11 | Outcome and error recorded for every tool call |
| A14 | Unpinned dependency pulled a breaking major version | Low | T25 | Version pins and lockfile; CycloneDX SBOM |

### Controls verified as effective
- **Code-enforced tool authorization** (agent AND user permissions), argument allowlists and the human approval gate (F3, F4, unit tests)
- **Poisoned MCP tool** blocked by description scan, **rug pull** caught by pinning, **scoped server token** enforced server-side, **no API keys** passed to the server (F9, F10, F12, F13)
- **Classifier-based prompt attack filter** blocked paraphrased attacks that regex missed, with no false positives on NIST content about injection (F16)
- **Fail-closed** behavior when the guardrail is unreachable (F16, unit test)
- **Safe output rendering** neutralized XSS and markdown-image exfiltration (F19)
- **Least-privilege runtime role:** can apply one guardrail and nothing else; proven by an AccessDenied test (F16)

## 5. Observations for the AI program
1. **Don't rely on the model to protect data.** It resisted every instruction attack but disclosed data whenever data was in its context. Data controls did all the protection work.
2. **Verify controls are running, not just configured.** Three issues (an unsaved file, a guardrail filter that never ran on input, a silent token limit) looked like working controls until logs proved otherwise.
3. **Weak tests hide failures.** Tightening one assertion raised a measured failure rate from 13% to 20%, because it exposed leaks the old test missed.
4. **The AI-BOM finds what testing doesn't.** The embedding data flow (A2) was invisible to the red team.

## 6. Limitations
- Small sample (1 to 5 attacks per risk, one run each); rates show direction, not statistical certainty.
- Hand-written attacks; automated attack generation would find more variants.
- Fake data and a lab environment only.
- Model behavior can change with provider updates; rerun tests after any model change.

## Appendix: evidence
| Document | Contents |
|---|---|
| `THREAT_MODEL.md` | MAESTRO and STRIDE threat model, revisions 1 and 2 |
| `findings.md` | Detailed findings F1 to F22 with test steps and results |
| `RISK_REGISTER.md` | Evidence-based register, generated from red team results |
| `RISK_ASSESSMENT.md` | Classification, EU AI Act analysis, approval conditions |
| `AI_BOM.md`, `sbom.cdx.json` | Models, data, tools, services and dependencies |
| `SYSTEM_CARD.md` | Intended use, limitations, evaluation summary |
| `redteam/promptfooconfig.yaml` | The attack suite |
| `tests/test_controls.py` | Unit tests for code controls |