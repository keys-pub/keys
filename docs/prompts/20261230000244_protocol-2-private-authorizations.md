# Keys.pub Protocol 2 specification and tests

## User requests

Ok lets review the updated v2 spec again from scratch. Are there any remaining security issues? Can we simplify MLS and recovery even further without losing functionality?

How does this compare to Keybase? How can the protocol benefit from using a sigchain, either a private one or a public one or specific sigchains for each use case (like a group chat)?

This sounds very complicated.. how can we simplify things. Also I don't like all my devices being known publically and don't think devices should be part of the sigchain?

Ok lets make these simplifications and fix the remaining issues from the review. Keep devices off the sigchain entirely. Update the v2 spec, whitepaper and tests.

## Delegated PR verification

Monitor the Keys.pub Protocol 2 specification and tests PR on branch spec/private-authorizations in keys-pub/keys. Use gh pr view spec/private-authorizations --repo keys-pub/keys --json number,headRefOid,statusCheckRollup and follow all checks including queued jobs to completion. Confirm if none are configured. Fix only in-scope failures in /tmp/keys-private-auth.qWddVioo/spec, retain coverage, commit and push any fixes to this branch and monitor the new head. Do not merge, deploy or change settings. Report the PR number, verified SHA and results. This delegated prompt is already logged.
