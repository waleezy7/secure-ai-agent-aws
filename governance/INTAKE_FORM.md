# AI Use Case Intake Form

Submit before building or buying any AI system. Completed example below for AI-001.

| # | Question | AI-001: Secure AI Agent |
|---|---|---|
| 1 | Use case name and business owner | Secure AI Agent; Security team |
| 2 | Problem it solves and expected benefit | Faster answers to security and AI risk questions from approved documents |
| 3 | Who uses it, and how many | Internal staff: intern, analyst, admin roles; pilot group |
| 4 | Build, buy, or build on a vendor model? | Built in-house on vendor models (Anthropic, Voyage AI) and AWS Bedrock Guardrails |
| 5 | What data does it read? Highest classification? | Public, standard and restricted documents; **personal data** (HR records) |
| 6 | Does data leave the organization? To whom? | Yes: Anthropic (prompts), Voyage AI (all document text at ingestion), AWS (guardrail checks) |
| 7 | Can it take actions (tools, APIs, writes)? | Yes: lookups, memory writes, HR export (human approval required) |
| 8 | Third-party plugins, MCP servers or open models? | Yes: one MCP server (vendor-intel) |
| 9 | Does it make or influence decisions about people? | No. Explicitly out of scope |
| 10 | External or customer-facing? | No. Internal only, localhost in pilot |
| 11 | EU users or EU market? | Not in the pilot; assess before any EU rollout |
| 12 | What happens if it's wrong? | Wrong guidance to staff; possible disclosure of personal or sensitive data |
| 13 | Human oversight in place | Approval gate for high-risk tools; audit log review |
| 14 | Tier score (see tiering standard) | Data 2, autonomy 1, impact 0, exposure 0, third-party 2 = **5: Tier 2** |
| 15 | Required next steps | Threat model, red team, privacy review, AI risk committee approval |