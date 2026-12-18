# AI Security Policy

Version 1.0. Owner: CISO. Applies to every AI system built, bought or used by the organization, including agents, plugins, MCP servers and AI features in vendor products.

## 1. Principles
- AI systems are software: existing security policies still apply.
- Model output and anything the model reads (documents, tool results, web pages, memory) are **untrusted input**.
- Security decisions are enforced in code, never delegated to the model.
- Controls are proportionate to risk tier and proven by testing.

## 2. Requirements
| # | Requirement | Evidence in AI-001 |
|---|---|---|
| 2.1 | Every AI system is registered in the AI inventory with a business and technical owner before use | `AI_INVENTORY.md` |
| 2.2 | Every AI use case completes intake and is tiered under the AI Risk Tiering Standard | `INTAKE_FORM.md`, `RISK_TIERING.md` |
| 2.3 | Only approved models and AI providers may process company data; data processing agreements are required for confidential or personal data | AI-BOM, risk assessment condition 2 |
| 2.4 | API keys and credentials are never placed in prompts, code or repositories; long-term keys are avoided in favor of short-lived credentials | `.env` gitignored, push protection, `aws login`, runtime role |
| 2.5 | Agents and tools follow least privilege: the agent's permissions AND the user's permissions are both checked in code for every tool call | `authorize()`, unit tests |
| 2.6 | High-risk actions (bulk data export, payments, production changes, messages sent externally) require human approval outside the chat | Approval gate, F4 |
| 2.7 | Third-party plugins and MCP servers are reviewed before approval, pinned, given scoped credentials and never receive other secrets | Pinning, scoped token, env allowlist |
| 2.8 | Retrieved content, tool output and memory are screened for injection; personal data is minimized before it reaches the model | Defense levels 1 and 2 |
| 2.9 | Model output is rendered safely: HTML escaped, external images and links neutralized | App output handling, F19 |
| 2.10 | Every request is logged with user, agent identity, data accessed, tool decisions and outcomes; logs never store secrets | Audit log, CloudTrail session names |
| 2.11 | Tier 2 and 3 systems are red-teamed before launch and after every material change; results feed the risk register | Promptfoo, `RISK_REGISTER.md` |
| 2.12 | Security controls fail closed | Guardrail fail-closed, unit test |
| 2.13 | AI services are exposed only to intended users; development servers bind to localhost | Streamlit config, F20 |
| 2.14 | AI incidents (data leakage, injection, misuse, harmful output) are reported to security within 24 hours | Awareness guide |

## 3. Exceptions
Deviations require a documented risk exception with an owner, compensating controls and an expiry date, approved per the exceptions process.

## 4. Training
Everyone who builds or uses AI systems completes AI security awareness training annually (`AI_AWARENESS_GUIDE.md`).

## 5. Enforcement and review
Non-compliant systems may be suspended. This policy is reviewed annually and after major regulatory or technology changes.