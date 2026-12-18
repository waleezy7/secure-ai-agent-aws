# AI Risk Tiering Standard

Every AI system is tiered at intake and re-tiered after any material change (new model, data, tool, user group or use).

## Tiers
| Tier | Meaning | Typical examples |
|---|---|---|
| Prohibited | Not allowed | Practices banned under EU AI Act Article 5; manipulation; social scoring; untargeted facial scraping |
| Tier 3: High | Significant impact on people or the business | Decisions about individuals (hiring, credit, access to services); EU AI Act high-risk (Annex III); autonomous actions on production systems |
| Tier 2: Elevated | Sensitive data or real actions, with human oversight | Internal agents with tools, personal data, third-party integrations |
| Tier 1: Low | Limited data and no actions | Internal drafting or summarization of public information |

## Scoring
Score each factor 0 to 2 and add them up. Any single "Tier 3 trigger" sets Tier 3 regardless of score.

| Factor | 0 | 1 | 2 |
|---|---|---|---|
| Data sensitivity | Public | Internal | Personal, confidential or regulated |
| Autonomy | Answers only | Tools with human approval for high-risk actions | Acts without approval |
| Impact on individuals | None | Indirect | Influences decisions about people |
| Exposure | Internal pilot | Internal production | External or customer-facing |
| Third-party components | None | Vetted vendors | Unvetted plugins, MCP servers or open models |

0 to 3: Tier 1. 4 to 6: Tier 2. 7 or more: Tier 3.

**Tier 3 triggers:** decisions about individuals; any EU AI Act Annex III use; autonomous actions on production systems or money.

## Required controls by tier
| Control | Tier 1 | Tier 2 | Tier 3 |
|---|---|---|---|
| Inventory entry and owner | Yes | Yes | Yes |
| AI-BOM and system card | Light | Yes | Yes |
| Threat model | No | Yes | Yes, independently reviewed |
| Red team before launch | No | Yes, internal | Yes, independent |
| Code-enforced authorization for tools | n/a | Yes | Yes |
| Guardrails (input and output) | Recommended | Yes | Yes |
| Human approval for high-risk actions | n/a | Yes | Yes, plus human review of outputs that affect people |
| Audit logging and monitoring | Basic | Yes | Yes, with alerting |
| Privacy review / DPIA | If personal data | Yes | Yes |
| Approval authority | Team lead | AI risk committee | AI risk committee and legal |
| Review cycle | Annual | Every 6 months and on change | Quarterly and on change |