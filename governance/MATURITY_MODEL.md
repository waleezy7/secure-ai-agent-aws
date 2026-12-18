# AI Security Maturity Model

Assessed system: AI-001 Secure AI Agent. Date: 2026-12-18.
Scores reflect one system in a pilot; an organization-wide assessment would need evidence across all AI systems.

## Levels
| Level | Name | Meaning |
|---|---|---|
| 1 | Initial | Ad hoc. Depends on individuals; nothing documented or repeatable |
| 2 | Developing | Some controls exist but are manual, partial or untested |
| 3 | Defined | Documented standards, applied consistently, with owners |
| 4 | Managed | Controls are measured and tested automatically; results drive decisions |
| 5 | Optimized | Continuously improved from metrics, incidents and threat intelligence |

## Domains and scores
| # | Domain | NIST AI RMF | Current | Target (production) | Evidence | Gap to close |
|---|---|---|---|---|---|---|
| 1 | Governance and accountability | GOVERN | **3** | 3 | AI security policy, owners named, approval conditions defined | An AI risk committee that actually meets and signs off |
| 2 | Inventory and risk management | GOVERN, MAP | **3** | 4 | Inventory, intake, tiering standard, risk assessment, evidence-based register | Register updated automatically on every red team run, with risk trends over time |
| 3 | Data protection | MAP, MANAGE | **2** | 4 | PII masked before inference (level 2); role-filtered retrieval | Salary leak (A1); restricted data sent to embedding provider (A2); no data classification beyond PII |
| 4 | Model and prompt security | MEASURE, MANAGE | **3** | 4 | Hardened prompt, classifier-based prompt attack filter, safe output rendering, canaries | Larger, paraphrased attack sets; retest on every model update |
| 5 | Agent and tool security | MANAGE | **4** | 4 | Code-enforced authorization (agent AND user), argument allowlists, approval gate, MCP pinning and scanning; all unit-tested in CI | Approval workflow outside the app (ticketing) |
| 6 | Identity and access | GOVERN, MANAGE | **2** | 4 | Least-privilege runtime role proven by AccessDenied; short-lived credentials; named sessions | Users identified by role name only; no SSO; memory not tied to verified identity (A3) |
| 7 | Supply chain | MAP, MANAGE | **3** | 4 | Version pins, lockfile, CycloneDX SBOM, AI-BOM, SHA-pinned CI actions, Dependabot, CodeQL | Automated SBOM generation and vulnerability gating in CI; vendor security reviews |
| 8 | Testing and assurance | MEASURE | **4** | 4 | Automated red team at three levels; 26 unit tests on every push; findings tracked to closure | Run the red team in CI on a schedule |
| 9 | Monitoring and incident response | MANAGE | **2** | 3 | Structured audit log with tool outcomes, guardrail events and stop reasons; CloudTrail attribution | No alerting, no detection rules, no AI incident playbook (step 14) |
| 10 | People and awareness | GOVERN | **2** | 3 | One-page awareness guide | No training program, completion tracking or role-based training for builders |

**Average: current 2.8, target 3.7.**

## Reading the results
- **Strongest:** agent and tool security, and testing and assurance (level 4). Controls are enforced in code and proven automatically on every change, which is the hardest part to get right in agentic AI.
- **Weakest:** data protection, identity, monitoring and people (level 2). These are where the open High findings and the production conditions sit.
- **Pattern:** technical controls are ahead of the operational program around them. That's typical of AI pilots built by engineering teams. The next investments are operational: identity, monitoring, data classification and training, not more filters.

## Priorities to reach target
1. Data protection, 2 to 4: fix A1 and A2, add data classification beyond PII
2. Identity and access, 2 to 4: SSO, verified identity for memory and logs
3. Monitoring, 2 to 3: alert rules and an AI incident playbook (step 14)
4. People, 2 to 3: annual training with completion tracking

Sequenced with owners and timing in `ROADMAP.md`.