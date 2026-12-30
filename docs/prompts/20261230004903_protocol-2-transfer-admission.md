# Keys.pub Protocol 2 specification and conformance tests

## User requests

This sounds very complicated.. how can we simplify things. Also I don't like all my devices being known publically and don't think devices should be part of the sigchain?

"In format `02` the last 3,309 bytes are always the signature. Everything before it is the original signed prefix. No field needs to be removed or reprinted."

I really don't like we have to accept all bytes before checking a signature or deciding we want to accept it in the first place...

I think we want a header where the sender proves they are who they say they are and signs the length of bytes it will send.. does this make sense.

The protocol needs to be built to prevent DOS or other attacks against the infrastructure not the cryptography itself.

Ok lets do it. Remove devices from the public sigchain, add authenticated headers and DOS protections, and fix the remaining issues from the last review. Update the v2 spec, whitepaper and tests.

## Delegated PR verification

Monitor the Keys.pub Protocol 2 specification and conformance tests pull request on branch spec/transfer-admission in keys-pub/keys. Use gh pr view spec/transfer-admission --repo keys-pub/keys --json number,headRefOid,statusCheckRollup and check all checks, including queued work, through completion on that exact head. Confirm if none are configured. Fix only in-scope failures in /private/tmp/keys-admission.wabwNgUg/spec, keep coverage, commit and push fixes to that branch, then monitor again. Do not merge, publish deployments or change settings. Report the PR number, verified SHA and results. This delegated prompt is already logged.
