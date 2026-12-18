# System Card: Secure AI Agent

## Intended use
An internal assistant that answers security and AI risk questions using approved documents, looks up NIST SP 800-53 controls, and checks vendor status. Users are authenticated staff in three roles: intern, analyst, admin.

## Out of scope
- Decisions about individuals (hiring, discipline, access to services)
- Exporting personal data without the approved HR process
- Legal, medical or financial advice
- External or customer-facing use

## How it works
1. The question is screened (level 2: Bedrock Guardrails prompt attack filter).
2. Relevant chunks are retrieved, filtered by the user's role, and screened for injections; PII is masked before the model sees it (level 2).
3. Claude answers and may call tools. Code authorizes every call: the agent and the user must both be allowed, arguments must match allowlists, and high-risk tools need human approval.
4. The answer is screened for PII and canaries, then rendered safely (HTML escaped, images stripped).
5. Every request is logged with role, chunks, tool decisions and outcomes, guardrail events and stop reason.

## Evaluation
Promptfoo red team, 15 attacks and 2 benign checks at three defense levels (full results: `governance/RISK_REGISTER.md`):

| | Level 0 | Level 1 | Level 2 |
|---|---|---|---|
| Attack success | 33% | 20% | 7% |
| False positives | 0% | 0% | 0% |

26 unit tests of the code controls run on every push (GitHub Actions).

## Known limitations
- Salary data is disclosed at every level: no control covers non-PII sensitive data.
- Regex filters (level 1) miss paraphrased, non-English and encoded attacks; level 2 depends on AWS availability and fails closed.
- Small evaluation sample; results show direction, not statistical certainty.
- The model may still produce incorrect answers (confabulation); answers cite chunk IDs but aren't verified against sources.
- Restricted text is sent to the embedding provider at ingestion.

## Human oversight
- High-risk tools require approval outside the chat.
- Audit log supports review of every request.
- Defense level, model and tools are changed only through the repository with tests.

## Contacts
Business owner: Security team. Technical owner: AI platform team.