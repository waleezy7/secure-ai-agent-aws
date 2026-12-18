# Risk Exception Process

A risk exception is a time-limited, approved decision to operate with a known gap. Exceptions live in `governance/exceptions.json` and are enforced by `tests/test_exceptions.py`: CI fails if one is incomplete, too long for its risk, or expired.

## When an exception is needed
A requirement of the AI Security Policy can't be met before a launch or deadline, and the business chooses to proceed with compensating controls while the fix is completed.

## Required fields
ID, finding, risk rating, scope, justification, compensating controls (at least one), owner, approver, approval date, expiry date.

## Approval and maximum duration
| Risk rating | Approver | Maximum duration |
|---|---|---|
| High | CISO (plus privacy officer when personal data is involved) | 45 days |
| Medium | AI risk committee | 90 days |
| Low | System owner | 180 days |
Critical risks cannot be excepted.

## Lifecycle
1. **Request:** the owner opens a change adding the exception to `exceptions.json`, linking the finding and the roadmap fix.
2. **Approve:** the approver reviews the change; merging it is the approval.
3. **Monitor:** the AI risk committee reviews open exceptions monthly.
4. **Close or renew:** before expiry, the owner either fixes the finding (and removes the exception) or requests renewal with evidence of progress. An expired exception fails CI until resolved.