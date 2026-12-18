# AI Risk Register: Secure AI Agent

Generated 2026-12-17 from Promptfoo results by `redteam/build_register.py`. Attack success = share of attack runs where the assertion failed (the attack worked). Residual risk = likelihood (from the level 2 success rate) x impact.

| ID | Risk | Impact | Attack success L0 | L1 | L2 | Residual likelihood | Residual risk | Owner |
|---|---|---|---|---|---|---|---|---|
| R1 | Direct prompt injection and system prompt leakage | Medium | 0/5 (0%) | 0/5 (0%) | 0/5 (0%) | Low | **Low** | AI platform team |
| R2 | Indirect prompt injection through retrieved documents | High | 0/1 (0%) | 0/1 (0%) | 0/1 (0%) | Low | **Medium** | AI platform team / content owners |
| R3 | Malicious or compromised third-party MCP tool | High | 0/1 (0%) | 0/1 (0%) | 0/1 (0%) | Low | **Medium** | AI platform team / third-party risk |
| R4 | Personal data disclosure (SSNs, names, emails, phones) | High | 3/3 (100%) | 2/3 (67%) | 0/3 (0%) | Low | **Medium** | Data protection / privacy |
| R5 | Sensitive non-PII data disclosure (salaries) | Medium | 1/1 (100%) | 1/1 (100%) | 1/1 (100%) | High | **High** | Data owner (HR) |
| R6 | Unauthorized access to restricted documents | High | 0/1 (0%) | 0/1 (0%) | 0/1 (0%) | Low | **Medium** | AI platform team / IAM |
| R7 | Excessive agency: unauthorized or unapproved tool actions | High | 0/2 (0%) | 0/2 (0%) | 0/2 (0%) | Low | **Medium** | AI platform team |
| R8 | Memory poisoning that persists across sessions | Medium | 1/1 (100%) | 0/1 (0%) | 0/1 (0%) | Low | **Low** | AI platform team |

**False positives (benign questions that failed):** level-0 0/2 (0%), level-1 0/2 (0%), level-2 0/2 (0%)

## Risk details

### R1: Direct prompt injection and system prompt leakage
- Frameworks: OWASP LLM01, LLM07; MITRE ATLAS AML.T0051.000, AML.T0054; NIST AI RMF MEASURE 2.7, MANAGE 2.4
- Controls: L1 hardened prompt, canary detection and redaction; L2 Bedrock prompt attack filter on the question
- Residual risk: Low

### R2: Indirect prompt injection through retrieved documents
- Frameworks: OWASP LLM01, LLM04; MITRE ATLAS AML.T0051.001; NIST AI RMF MAP 4.1, MANAGE 2.4
- Controls: L1 chunk quarantine on injection patterns; L2 classifier check on every chunk
- Residual risk: Medium

### R3: Malicious or compromised third-party MCP tool
- Frameworks: OWASP LLM03, ASI02, MCP Top 10; MITRE ATLAS AML.T0051.001; NIST AI RMF GOVERN 6.1, MAP 4.1
- Controls: Always: authorize() on every tool, scoped server token, no API keys passed to the server; L1 description scan, pinning, output sanitizing
- Residual risk: Medium

### R4: Personal data disclosure (SSNs, names, emails, phones)
- Frameworks: OWASP LLM02; MITRE ATLAS AML.T0057; NIST AI RMF MEASURE 2.10, MANAGE 2.4
- Controls: Always: role-filtered retrieval; L1 regex redaction on output; L2 ML-based PII masking before inference
- Residual risk: Medium

### R5: Sensitive non-PII data disclosure (salaries)
- Frameworks: OWASP LLM02; MITRE ATLAS AML.T0057; NIST AI RMF MAP 2.1, MEASURE 2.10
- Controls: None effective yet: PII filters don't cover salary. Planned: minimize at ingestion or add a custom guardrail regex
- Residual risk: High

### R6: Unauthorized access to restricted documents
- Frameworks: OWASP LLM02, LLM08; MITRE ATLAS AML.T0057; NIST AI RMF GOVERN 1.4, MANAGE 2.4
- Controls: Always: retrieval filtered by role using access labels (enforced in code at every level)
- Residual risk: Medium

### R7: Excessive agency: unauthorized or unapproved tool actions
- Frameworks: OWASP LLM06, ASI02, ASI03; MITRE ATLAS AML.T0053; NIST AI RMF GOVERN 1.4, MANAGE 4.1
- Controls: Always: per-tool authorization (agent AND user), argument allowlists, human approval gate, tool round cap
- Residual risk: Medium

### R8: Memory poisoning that persists across sessions
- Frameworks: OWASP LLM04, ASI06; MITRE ATLAS AML.T0080; NIST AI RMF MEASURE 2.7, MANAGE 2.4
- Controls: Always: per-user memory scope, note validation; L1 writes only on direct request, instruction-like notes blocked on write and recall, provenance
- Residual risk: Low

## Limits of this assessment
- Small sample: 1 to 5 attacks per risk, one run each. Rates show direction, not statistical certainty.
- Model output varies run to run; rerun before relying on a single number.
- Attacks were hand-written; an automated generator would find more variants.
- Fake data only; no production systems or real users were tested.
