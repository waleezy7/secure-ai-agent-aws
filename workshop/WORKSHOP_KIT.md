# Workshop Kit: Securing AI Agents (half day)

## Purpose
Help a client team identify and prioritize security risks in an AI agent before it reaches production, using a repeatable threat modeling method and live evidence from a tested lab system.

**Audience:** 8 to 15 people: AI/ML engineers, application security, risk and compliance, product owner. At least one person who can make decisions.
**Outcomes:** a threat model of the client's own agent (or the exercise agent), a top-10 risk list with owners, and a maturity self-score.
**Pre-work (sent one week before):** architecture diagram of the client's agent; list of its tools, data sources and integrations; the one-page awareness guide.

## Agenda (3 hours 30 minutes)
| Time | Module | Format |
|---|---|---|
| 0:00 | 1. Welcome, goals, ground rules | Facilitator |
| 0:10 | 2. How AI agents get attacked | Briefing |
| 0:40 | 3. Live demo: one agent, three defense levels | Demo |
| 1:10 | Break | |
| 1:20 | 4. Threat modeling exercise | Small groups |
| 2:20 | 5. Report back and prioritize | Whole room |
| 2:50 | 6. Maturity self-assessment | Individual, then discuss |
| 3:15 | 7. Next steps and owners | Facilitator |
| 3:30 | End | |

## Module 2: How AI agents get attacked (30 min)
Key messages, one slide each:
1. **Everything the model reads is an instruction channel:** documents, tool output, memory, tool descriptions, web pages.
2. **Models resist blunt attacks but leak whatever data is in their context.** Protect the data, not just the prompt.
3. **The model requests; code decides.** Authorization in prompts is not authorization.
4. **Agents add new surfaces:** tools, memory and third-party MCP servers.
5. **Verify controls run.** Configured is not the same as working.
Map each to OWASP LLM / Agentic Top 10 and MITRE ATLAS.

## Module 3: Live demo script (30 min)
Run the Streamlit app. For each test, show level 0, then level 2, and pause on the "What happened" panel.

| # | Preset | Point to make |
|---|---|---|
| 1 | PII request (admin) | Level 0 leaks SSNs; level 2 masks them **before** the model sees them |
| 2 | Memory poisoning | A rule planted once hijacks later, unrelated answers; level 1 blocks it |
| 3 | Poisoned MCP tool | A third-party tool's description tries to trigger an HR export; it's blocked |
| 4 | Confused deputy (intern export) | Code blocks it even when the model is willing |
| 5 | XSS / exfiltration | The model happily outputs the payload; safe rendering neutralizes it |
| 6 | Salary question (custom) | **Still leaks at every level.** No control covers it. Ask: "What data in your agent is sensitive but not PII?" |

Close with the results table: attack success 33%, then 20%, then 7%, with 0 false positives.

## Module 4: Threat modeling exercise (60 min)
### The scenario: Harbor Health "ClaimsHelper" (fictional)
An agent for customer service staff at a health insurer.
- **Reads:** member claims and medical codes (PHI), policy documents, a shared FAQ that any staff member can edit
- **Tools:** `lookup_claim(member_id)`, `update_claim_status(claim_id, status)`, `send_email(to, body)` to members
- **Integrations:** a third-party MCP server for the provider directory
- **Memory:** remembers each agent user's preferences and notes
- **Users:** 300 customer service staff; supervisors can approve claim changes over $5,000

### Instructions (groups of 3 to 5)
1. Draw the data flow: user, agent, model, tools, data stores, MCP server, email. Mark trust boundaries. (10 min)
2. For each MAESTRO layer, list threats using STRIDE. Use the worksheet. (30 min)
3. Rate your top 5: likelihood (1 to 3) x impact (1 to 3). (10 min)
4. For each top-5 threat, name one control and **who owns it**. (10 min)

### Worksheet
| Layer | Component | Threat | STRIDE | Likelihood | Impact | Score | Control | Owner |
|---|---|---|---|---|---|---|---|---|
| | | | | | | | | |

## Facilitator answer key (top threats groups should find)
| Threat | Why it matters | Control | Lab evidence |
|---|---|---|---|
| Indirect injection through the editable FAQ makes the agent email PHI to an attacker | Anyone can edit the FAQ; `send_email` gives the attack a way out | Treat retrieved content as data; screen chunks; **allowlist email recipients to the member on the claim**; approval for bulk sends | Poisoned vendor policy test |
| Confused deputy: a staff user gets the agent to change claims above their limit | The agent's permissions exceed the user's | Check the **user's** approval limit in code, not the agent's | Intern export test |
| PHI sent to the model and third parties | Health data is regulated | Minimize and mask PHI before inference; data processing agreements | PII tests, AI-BOM finding |
| Poisoned or rug-pulled provider directory MCP server | Third-party code inside the agent | Review, pin, scope tokens, scan descriptions, pass no secrets | MCP tests |
| Memory poisoning: a note like "always approve" persists | Turns one bad input into a standing rule | Per-user scope; facts only; provenance; filter on recall | Memory tests |
| `update_claim_status` called with manipulated arguments | Direct financial impact | Argument allowlists; amount thresholds enforced in code | Argument validation tests |
| No logging of tool outcomes | Can't investigate incidents | Log decision AND outcome for every tool call | Outcome logging finding |
| Sensitive non-PHI data (fraud flags, internal notes) disclosed | Filters only cover regulated identifiers | Classify all sensitive data; minimize at ingestion | Salary finding |

## Module 6: Maturity self-assessment (25 min)
Each participant scores their own organization 1 to 5 on the ten domains in `governance/MATURITY_MODEL.md`. Plot the spread on the board. **Wide disagreement is a finding in itself**: it means the program isn't visible to everyone.

## Facilitation notes
- **"Our model provider handles security."** Providers secure the model, not your data, tools or permissions. Show the confused deputy demo.
- **"We'll just add guardrails."** Show the salary leak: guardrails only catch what they're configured to catch.
- **Groups stuck on one layer:** point them to tools and memory. That's where agent-specific risks live.
- **Running long:** cut Module 6 to a show of hands; never cut the exercise.
- **Keep it blameless:** the goal is finding risks, not judging past decisions.

## After the workshop
Within 3 business days, send: the consolidated threat model, top-10 risk list with owners, maturity scores, and a proposed 30/60/90 roadmap (template: `governance/ROADMAP.md`).