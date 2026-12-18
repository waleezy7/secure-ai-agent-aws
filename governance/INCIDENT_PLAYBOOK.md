# AI Incident Playbook

Alerts come from `src/monitor.py`. Severity sets the response time: critical within 1 hour, high within 4 hours, medium next business day, low weekly review.

| Alert | First response | Then |
|---|---|---|
| `canary-in-output` (critical) | Switch the system to level 2 or take it offline; preserve the audit log entry | Find which control failed; rerun the red team; notify privacy if real data was involved |
| `repeated-denials` (high) | Identify the user and session; check for a compromised account | Interview or suspend; review everything that user did in the window |
| `high-risk-tool-denied` (high) | Confirm with the user whether the export was intended | If not intended, treat as possible injection and review retrieved content for that request |
| `injection-in-tool-output` (high) | Disable the tool or MCP server that returned it | Contact the vendor; re-review and re-pin before re-enabling |
| `mcp-tool-blocked` (high) | Keep the tool disabled | Diff the description against the pinned version; escalate to third-party risk |
| `guardrail-unavailable` (high) | Confirm the system is failing closed (requests blocked) | Restore AWS access; check for credential expiry or an AWS incident |
| `poisoned-content` (medium) | Tell the document's owner | Remove the injected text, find who added it, re-index |
| `memory-poisoning` (medium) | Inspect the user's stored notes | Purge the note; check whether the user was the attacker or a victim |
| `prompt-attack-blocked` (medium) | None if isolated | Investigate if repeated by one user (pairs with `repeated-denials`) |
| `answer-truncated`, `tool-error` (low) | Weekly review | Raise the token budget or fix the tool if frequent |

After every high or critical incident: add a finding, update the risk register, and add a red team test that reproduces it.