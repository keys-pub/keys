# Keys.pub Protocol 2 specification and conformance tests

## User requests

Could we register devices on sigchain (and get benefits of that) but leave the amount of devices and names and details hidden?

Ok lets do it. Use the padded device registry on the public sigchain and keep device counts and details hidden. Update the v2 spec, whitepaper and tests.

## Delegated PR verification

Monitor the Keys.pub Protocol 2 specification and conformance tests pull request on branch spec/padded-device-registry in keys-pub/keys. Use gh pr view spec/padded-device-registry --repo keys-pub/keys --json number,headRefOid,statusCheckRollup and check all checks including queued work through completion on that exact head. Confirm if none are configured. For a hosted runner capacity cancellation retry only the affected job. Fix only in-scope failures in /private/tmp/keys-registry.ZrmRfaGG/spec, keep coverage, commit and push fixes to that branch, then monitor again. Do not merge, publish deployments or change settings. Report the PR number, verified SHA and results. This delegated prompt is already logged.
