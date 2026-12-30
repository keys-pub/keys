# Keys.pub Protocol 2 specification and tests

## User requests

Ok lets review the updated v2 spec again from scratch. Are there any remaining security issues? Can we simplify MLS and recovery even further without losing functionality?

ok do it

Ok lets fix all of these issues and make the simplifications you recommended. Update the v2 spec, whitepaper and tests.

## Delegated PR verification

Monitor the Protocol 2 specification and tests PR on branch spec/mls-delivery in keys-pub/keys. Use gh pr view spec/mls-delivery --repo keys-pub/keys --json number,headRefOid,statusCheckRollup and follow every check, including queued jobs, to completion. Confirm if none are configured. Fix only in-scope failures in /tmp/keys-pub-delivery.xY411mKQ/spec, retain test coverage, commit and push fixes to this branch and monitor any new head. Do not merge, deploy or change settings. Report PR number, verified SHA and results. This delegated prompt is already logged.

## Delegated verification after the approval and acceptance changes

Recheck keys-pub/keys PR #181 on spec/mls-delivery after the new release and acceptance test changes. Use gh pr view 181 --repo keys-pub/keys --json number,headRefOid,statusCheckRollup and monitor all jobs including queued checks on the updated head through completion. Fix only in-scope failures in /tmp/keys-pub-delivery.xY411mKQ/spec, retain coverage, commit and push any fixes, then follow checks on the new head. Do not merge, deploy or change settings. Report the exact final head and results. This follow-up is logged.
