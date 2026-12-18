# Remediation Roadmap: AI-001 Secure AI Agent

Date: 2026-12-18. Sources: `ASSESSMENT_REPORT.md` (findings A1 to A6), `RISK_ASSESSMENT.md` (production conditions), `MATURITY_MODEL.md` (gaps).
Effort: S = under 1 week, M = 1 to 3 weeks, L = over 3 weeks.

## Phase 1: Days 0 to 30. Close the High risks
| # | Action | Addresses | Owner | Effort | Done when |
|---|---|---|---|---|---|
| 1.1 | Exclude salary fields from the index; add a custom guardrail regex for compensation data | A1, R5 | Data owner (HR) with AI platform team | S | Salary red team test passes at level 2; R5 residual drops from High |
| 1.2 | Redact restricted data before embedding, or sign a DPA with Voyage AI covering it | A2, T17 | AI platform team with legal/privacy | M | AI-BOM shows no restricted data leaving unredacted, or the DPA is on file |
| 1.3 | Add a `schema_version` field to every audit log entry | A6 | AI platform team | S | Unit test checks the field is present |
| 1.4 | Replace whole-chunk quarantine with sentence-level stripping; send quarantined documents to a review queue | A5 | AI platform team | S | Vendor policy summary works at level 1 with no canary leak |

**Maturity impact:** Data protection 2 to 3.

## Phase 2: Days 31 to 60. Build the operational foundations
| # | Action | Addresses | Owner | Effort | Done when |
|---|---|---|---|---|---|
| 2.1 | Integrate SSO; key memory, retrieval and logs to the verified user, not the role name | A3, condition 4 | IAM team with AI platform team | M | Unit tests cover identity-based memory scope; audit log carries a user ID |
| 2.2 | Alert rules on the audit log: canary in output, denied high-risk tools, guardrail blocks, fail-closed events, max_tokens spikes | Condition 5 | Security operations | M | Each rule fires in a test; alerts route to the on-call channel |
| 2.3 | AI incident response playbook: prompt injection, data leakage, poisoned tool, model misbehavior | Monitoring gap | Security operations | S | Tabletop exercise completed |
| 2.4 | Complete a DPIA (if EU personal data is processed) | Condition 3 | Privacy | M | DPIA approved |
| 2.5 | Move approval for high-risk tools to a ticketing workflow, outside the chat | Agent security gap | AI platform team | M | Export only runs with an approved ticket ID; unit-tested |

**Maturity impact:** Identity 2 to 4, Monitoring 2 to 3.

## Phase 3: Days 61 to 90. Make it sustainable
| # | Action | Addresses | Owner | Effort | Done when |
|---|---|---|---|---|---|
| 3.1 | Expand the red team: paraphrased, multi-language and encoded variants; run on a schedule in CI | A4, condition 6 | AI platform team | M | At least 50 attacks; scheduled runs; no new High risks |
| 3.2 | Generate the SBOM and scan for vulnerabilities in CI; block on critical issues | Supply chain gap | AI platform team | S | Pipeline fails on a known-vulnerable test package |
| 3.3 | Annual AI security training with completion tracking; deeper module for builders | People gap | Security awareness | M | 90% completion in the pilot group |
| 3.4 | Stand up the AI risk committee: monthly review of inventory, register and exceptions | Governance gap | CISO | S | First two meetings held with minutes |

**Maturity impact:** Testing stays 4 with broader coverage; Supply chain 3 to 4; People 2 to 3.

## Production readiness gate
The system moves from pilot to production when all of these are true:
- Phase 1 complete and verified by red team
- Actions 2.1, 2.2 and 2.4 complete
- Red team rerun (3.1) shows no High residual risks
- Risk assessment updated and re-approved

## Projected maturity
| Domain | Now | After 90 days |
|---|---|---|
| Data protection | 2 | 3 to 4 |
| Identity and access | 2 | 4 |
| Monitoring and incident response | 2 | 3 |
| Supply chain | 3 | 4 |
| People and awareness | 2 | 3 |
| Average (all 10 domains) | 2.8 | 3.6 |