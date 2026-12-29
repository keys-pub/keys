# Keys for macOS and Keys Protocol 1

## User request

We want to create a new from scratch version of the macos version of Keys app from keys.pub ([https://keys.pub](https://keys.pub))

First create a spec based on the current version of the app and the cryptographic protocol.
Evaluate the spec and fix the problems with it.
One problem I think is it lacks versioning in case changes need to be made.
And verifying the signature by reading bytes 9:97 seems bad, if we had the key id first then it would be easier. We stgill want to avoid parsing before verifying the content ([https://keys.pub/docs/specs/sigchain.html#verifying-the-signature](https://keys.pub/docs/specs/sigchain.html#verifying-the-signature)).

So create a new spec. When starting out, understand the reason for this new protoocl and why it is better. Then evaluate it and decisde whether there are more improvements to make as part of the analysis.

## Follow-up

FYI, we'll want this new version to be written completely from scratch in rust... with a native swift frontend btw. This shouldn't matter too much when coming up with the spec.

## Delegated PR monitoring prompt (GPT-6 Luna)

Monitor the GitHub PR for spec/macos-sigchain-v2 in keys-pub/keys through completion using gh. Report the URL, head and all checks. Diagnose and fix any failures within this change's scope, commit and push fixes to that branch, and monitor the latest head again. Do not weaken or bypass checks, change repository settings, or merge. Report unrelated baseline or infrastructure failures with evidence before changing unrelated code. The delegation is already logged in docs/prompts.

## Delegated CI follow-up (GPT-6 Luna)

Please address the observed baseline CI failures in a separate commit on this branch. Keep all assertions about encoded bytes and signatures, using the repo's in-memory HTTP fixtures for dead or unstable endpoints and comparing dumps without allocator capacity. Use compatible Go and lint tool versions for CI. Fix the security job tooling if needed without disabling rules. Add a Rust conformance test job for docs/spec/conformance. Do not modify production crypto or suppress findings. Push and monitor all checks. I will log this prompt, so include the prompt file in your commit.

## Delegated status check

Please send an interim status on CI diagnostics and progress. My local specification update is already committed at 1f914f3 and will be included when you push.

## Delegated commit confirmation

The prompt log is complete. Include it in your commit and proceed.

## Delegated test review

In the new HTTP fixture callbacks, assert each exact expected URL so a routing regression still fails locally. Reuse the expected proof string with JSON encoding or existing testdata instead of duplicating long literals. Please use cargo test --locked in CI, check out before setup-go for the module cache, and avoid pinning the Go test matrix to an outdated patch unnecessarily.

## Delegated security check repair

I ran gosec v2.22.4 locally and confirmed three G304 findings in temporary output creation for Backup, SignFile and VerifyFile. Please fix those CI findings in a separate commit with exclusive randomly named mode-0600 temporary files in the destination directory, keeping rename, cleanup, Go module compatibility and all cryptographic processing intact. Include regression coverage for preserving preexisting .tmp siblings. I logged this prompt.

## Follow-up on protocol scope

Let's create a completely new cryptographic protocol spec which fixes all the issues with the current one.
We don't need compatibility.

## Delegated CI coordination

The new protocol will be called Keys Protocol 1 with no legacy support. Keep the same conformance path and command, and call the job step "Test Keys protocol vectors". I am replacing the spec and vectors. Only stage your CI and Go changes and the prompts file. Keep monitoring after your push.

## Delegated linter follow-up

The job log is available via gh api repos/keys-pub/keys/actions/jobs/159189999395/logs --allow-escape-sequences. golangci-lint-action@v2 reinstalls Go 1.27.5 after setup-go selected 1.24.13. Please ensure the linter uses the intended compatible Go version and rerun. Include the prompt log with this fix.

## Delegated final monitoring

Monitor the latest Keys Protocol 1 head on PR #176 through completion, including the updated five Rust tests. Fix any remaining CI failures within scope without bypassing checks. I have logged this prompt.

## Delegated final lint repair

Latest head fe80843 has exactly two SA1006 findings per check-run annotations in users/github_test.go:93 and users/reddit_test.go:28. Please switch t.Logf(msg) to t.Log(msg), include the updated prompt log, and push now if you haven't yet. Watch the new head.

## Delegated final head verification

Please monitor the final prompt-log commit on PR #176 as well. I am committing the prompt log myself. Report the final checked head and conclusions without any more edits if green.

## Follow-up on post-quantum defaults and recovery

- Can we use post quantum keys (based on recent developments?) Change the default key types. (No compatibility needs, still in the design phase.)
- Can we address "Root compromise, witness availability and forward secrecy are explicitly documented limitations."

## Delegated post-quantum PR verification

Monitor the updated head of keys-pub/keys PR #176 on spec/macos-sigchain-v2 through completion using gh. Diagnose and fix failures within this change's scope without weakening or bypassing checks, commit and push any fixes, and monitor the latest head again. Do not merge or change settings. Report final SHA and check results. This prompt is already logged.

## Follow-up on asynchronous forward secrecy

Can we get forward secrecy without requiring the recipient to be online? How does Signal handle this, and can we incorporate something similar into the spec?

## Delegated verification of Queued delivery

Monitor the latest Queued delivery commit on keys-pub/keys PR #176 on spec/macos-sigchain-v2 using gh until all checks finish, including waiting for queued macOS runners. Fix failures within scope without weakening checks, commit and push any required fixes, and monitor the new head again. Do not merge or change settings. Report the final head SHA and results. This prompt is already logged.

## Follow-up on persistent sessions

Can we incorporate something like Signal's Triple Ratchet into the spec now? What would the advantages and disadvantages be over the current design?

## Follow-up on group messaging

I want group chats to work well in this architecture too.

## Delegated direct and group chat PR verification

Monitor the latest direct and group chat commit on keys-pub/keys PR #176 on spec/macos-sigchain-v2 using gh until all checks finish, including queued runners. Fix any failures within scope without weakening checks, commit and push any required fixes, and monitor the new head again. Do not merge or change settings. Report the final head SHA and results. This prompt is already logged.

## Follow-up on a common MLS conversation protocol

Could we use MLS for one-to-one conversations too? what if we want a 1-1 chat to become a group chat?

## Delegated verification of two-member MLS and expansion

Monitor the latest two-member MLS and chat expansion commit on keys-pub/keys PR #176 on spec/macos-sigchain-v2 using gh until all checks finish, including queued runners. Fix failures within scope without weakening checks, commit and push any required fixes, and monitor the new head again. Do not merge or change settings. Report the final head SHA and results. This prompt is already logged.

## Follow-up on MLS as the only chat protocol

Ok lets go fulling into MLS and remove the stuff we won't be using from the spec. Leave a short note on why we are not using triple ratchet etc.

## Delegated MLS-only verification

Monitor the latest MLS-only cleanup commit on keys-pub/keys PR #176 on spec/macos-sigchain-v2 using gh until all checks finish, including queued runners. Fix failures within scope without weakening checks, commit and push any required fixes, and monitor the new head again. Do not merge or change settings. Report the final head SHA and results. This prompt is already logged.

## Follow-up on simplifying file transfers with MLS

Do we still need Queued and Live for file transfers? Could we use MLS for those too and simplify the protocol further?

## Delegated MLS file transfer verification

Monitor the latest MLS attachment commit on keys-pub/keys PR #176 on spec/macos-sigchain-v2 using gh until all checks finish, including queued runners. Fix failures within scope without weakening checks, commit and push any required fixes, and monitor the new head again. Do not merge or change settings. Report the final head SHA and results. This prompt is already logged.

## Follow-up on portable archives and MLS

Do we still need a separate protocol for Archive? Could we use MLS for that too and still have portable encrypted files that can be reopened later?

## Delegated archive verification

Monitor the latest archive portability commit on keys-pub/keys PR #176 on spec/macos-sigchain-v2 using gh until all checks finish, including queued runners. Fix failures within scope without weakening checks, commit and push any required fixes, and monitor the new head again. Do not merge or change settings. Report the final head SHA and results. This prompt is already logged.

## Follow-up on simplifying the protocol and sharing HPKE

Review everything for simplifcation. Dont make mistakes.

Could we use the same HPKE ciphersuite that MLS uses for Archive too to simplify the cryptographic primitives we need to support?

## Delegated shared HPKE and simplification verification

Monitor the latest shared HPKE and witness simplification commit on keys-pub/keys PR #176 on spec/macos-sigchain-v2 using gh until all checks finish, including queued runners. Fix failures within scope without weakening checks, commit and push any required fixes, and monitor the new head again. Do not merge or change settings. Report the final head SHA and results. This prompt is already logged.

## Follow-up on a common signature and hash profile

Could we use ML-DSA-44 and SHA-384 everywhere too? What would the tradeoffs be? Remember we don't need compatibility with anything.

## Delegated common signature and hash verification

Monitor the latest ML-DSA-44 and SHA-384 commit on keys-pub/keys PR #176 on spec/macos-sigchain-v2 using gh until all checks finish, including queued runners. Fix failures within scope without weakening checks, commit and push any required fixes, and monitor the new head again. Do not merge or change settings. Report the final head SHA and results. This prompt is already logged.

## Delegated follow-up on signature key generation

The PR now includes the FIPS 204 key generation requirement and a history head check. Monitor the new head of keys-pub/keys PR #176 through all checks, including queued runners. Fix failures within scope without weakening checks, commit and push any required fixes and monitor the resulting head again. Do not merge or change settings. Report the final SHA and results. This prompt is already logged.

## Follow-up on compact identifiers

Could we truncate SHA-384 to 256 bits for identifiers so we can keep the shorter key IDs? What would the security tradeoffs be?

## Delegated compact ID verification

Monitor the latest compact identity and signing key ID changes on keys-pub/keys PR #176 on spec/macos-sigchain-v2 using gh until all checks finish, including queued runners. Verify the final head. Fix any failures within scope without weakening checks, commit and push any fixes and monitor the new head again. Do not merge or change settings. Report the final SHA and check results. This prompt is already logged.

## Follow-up on full SHA-384 IDs and cryptographic migration

Actually 88 characters is fine (vs 63).... just use 384... but also what is AI breaks down 384 more easily than we thought.. how would we deal with that... that is an important and maybe the most important part of this protocol is handling this type of thing

## Delegated profile transition verification

Monitor the latest full SHA-384 IDs and profile migration commit on keys-pub/keys PR #176 on spec/macos-sigchain-v2 using gh until all checks finish. Stay through queued runners and retry any job cancelled before it starts. Fix any failures within scope without weakening checks, commit and push fixes and monitor the new head again. Do not merge or change settings. Report the verified final SHA and check results. This prompt is already logged.

## Follow-up on migration without a central authority or periodic check-ins

I don't like the idea of a centralized kill switch or requiring users to be online every 7 days. Can we handle cryptographic migration without introducing those dependencies?

## Delegated offline migration verification

Monitor the new user-controlled migration commit on keys-pub/keys PR #176, branch spec/macos-sigchain-v2, until all checks finish. Verify the head with gh pr view 176 --json headRefOid,statusCheckRollup. Stay through queued runners. Retry jobs cancelled before they start. Fix any failures within scope without weakening checks, commit and push required fixes, then monitor the new head again. Do not merge or change settings. Report the verified final SHA and each check result. This delegated prompt is already logged.

## Follow-up on single-owner identities and direct exchange

I don't want to deal with multisig witnesses or centralized infrstructure.. remove protocols around that

## Delegated peer exchange verification

Monitor the new single-owner and peer exchange commit on keys-pub/keys PR #176 on spec/macos-sigchain-v2 with gh pr view 176 --json headRefOid,statusCheckRollup until all checks finish, including queued runners. Retry jobs canceled before they start. Fix any failures within scope without weakening checks, commit and push required fixes and monitor the new head again. Do not merge or change settings. Report the verified final SHA and each check result. This prompt is already logged.

## Follow-up on group changes when an administrator is offline

Can we avoid group membership changes stalling if the selected administrator is offline? Why do we need a selected administrator in the first place?

## Delegated concurrent membership verification

Monitor the concurrent MLS membership changes on keys-pub/keys PR #176, branch spec/macos-sigchain-v2, with gh pr view 176 --json headRefOid,statusCheckRollup until all checks finish, including queued runners. Retry jobs canceled before they start. Fix failures within scope without weakening checks, commit and push any fixes and monitor the new head again. Do not merge or change settings. Report the verified final SHA and each check result. This prompt is already logged.

## Follow-up on automatic reconnection after partitions

Can we handle network partitions and resolve conflicting membership changes automatically when peers reconnect? I don't like the idea of having to recreate the group, and the two second window seems arbitrary.

## Delegated automatic reconnection verification

Monitor the automatic MLS reconnection change on keys-pub/keys PR #176, branch spec/macos-sigchain-v2, with gh pr view 176 --json headRefOid,statusCheckRollup until all checks finish, including queued runners. Retry jobs canceled before they start. Fix failures within scope without weakening checks, commit and push any fixes and monitor the new head again. Do not merge or change settings. Report the verified final SHA and each check result. This delegated prompt is already logged.

## Follow-up on public account claims and portable keys

Does the new protocol handle publishing and verifying signed claims on sites like github?

Ok lets add support for publishing, verifying and revoking signed claims on GitHub and other sites without requiring centralized infrastructure. Update the spec and whitepaper.

Also the old design used a key id which was actually both the signing and encryption key (via conversion). Can the new protocol adopt the same system with the new key format?

Are you sure there is no way to turn an id into a key like we did in v1? ARE YOU REALLY SURE!?!?!?

Can ids be a fingerprint (signed output from the key)... should we have key rotations force a whole new identity to keep this idea?

## Delegated verification of the claims update

Monitor the public claims and self-contained ID change on keys-pub/keys PR #176 on spec/macos-sigchain-v2 with gh pr view 176 --repo keys-pub/keys --json headRefOid,statusCheckRollup until all checks finish, including queued runners. Retry jobs canceled before they start. Fix failures within scope without weakening checks, commit and push any fixes and monitor the new head again. Do not merge, deploy or change settings. Report the verified final SHA and each check result. This prompt is already logged.

## Follow-up on rotation and chat continuity

Is that desirable? Should we reconsider?

## Delegated verification of the rotation update

Monitor the revised trusted-device rotation rules on keys-pub/keys PR #176, branch spec/macos-sigchain-v2, with gh pr view 176 --repo keys-pub/keys --json headRefOid,statusCheckRollup through completion of every check on the newest head. Include queued jobs, retry cancellations before runner start on the current head only, and fix any failures within scope without weakening checks. Commit and push any fixes, recheck the head and report the SHA and results. Do not merge, deploy or change settings. This prompt is already logged.

## Follow-up on a single signing key and history

while you are doing that.,..

consider...

the old keys v1  was just a single key with 1 sigchain and that was super nice


could we do that and then build upon that? but allow simple things to use the single key and sigchain

## Delegated verification of the one-key update

Monitor the one-key update on keys-pub/keys PR #176, branch spec/macos-sigchain-v2, with gh pr view 176 --repo keys-pub/keys --json headRefOid,statusCheckRollup. Keep monitoring the current head until ALL six checks finish. Do not conclude while macOS is queued. If GitHub cancels before assigning a runner, retry that job on the current head and continue monitoring. Fix in-scope failures without weakening checks, commit and push any fixes, and recheck the new head. Do not merge, deploy, or change settings. Report the verified head and each result. This prompt is already logged.

## Follow-up on group messaging from the simple setup

So update the v2 spec with the simple setup... then use it to build up the protocol for group messaging using it (and consider what we did in earlier v2 discussions)

## Delegated verification of one-key group messaging

Monitor the one-key MLS update on keys-pub/keys PR #176 with gh pr view 176 --repo keys-pub/keys --json headRefOid,statusCheckRollup. Follow all six jobs on the newest head through completion, including queued macOS. Retry jobs canceled before acquiring a runner. Fix in-scope failures without weakening tests, commit and push fixes and monitor the new head again. Do not merge, deploy or change settings. Report head and results. This prompt is already logged.

## Delegated verification of starting a separate group

Monitor the separate group and expansion examples on keys-pub/keys PR #176 with gh pr view 176 --repo keys-pub/keys --json headRefOid,statusCheckRollup. Follow all six jobs on the newest head through completion, including queued macOS. Use gh run watch on the latest Test run and do not finish while macOS is queued. Retry jobs canceled before acquiring a runner. Fix in-scope failures without weakening tests, commit and push fixes and monitor the new head again. Do not merge, deploy or change settings. Report head and results. This prompt is already logged.

## Follow-up on the original protocol

Don't talk about the original "Keys app" in v2, talk about the original v1 protocol... In fact, create a same whitepaper type website for v1 that we have for v2 and put it at keys.pub/v1, except it is for the old protocol.

## Delegated verification of the v1 protocol comparison

Monitor the v1 protocol comparison update on keys-pub/keys PR #176, branch spec/macos-sigchain-v2, in GPT-6 Luna. Verify the exact latest head with gh pr view and follow all jobs through completion. Retry cancellations before runner acquisition. Fix failures in scope without weakening tests, commit and push fixes and check the updated head again. Do not merge, deploy or change settings. Report the head and final results. This prompt is already logged.

## Protocol name

Call it Keys.pub Protocol 2, Not "Keys" protocol

## Follow-up on the design goals

keys.pub was inspired by Keybase but simplified to be more like PGP... I want v2 to be an improved version that can handle.. multiple devices (and losing them), group chats, hardware keys, passkeys (idk?), post quantum, room to handle weakened crypto from AI, using latest research, using sigchains for trust webs and starting simple then building up.  Is V2 doing this.. if you started over from scratch with this in mind would v2 be like it is now?

This review is advisory. The specification edit clarifies which wire profile the earlier naming request refers to. It adds no new protocol behavior.

## Delegated check after clarifying the profile name

Recheck keys-pub/keys PR #176 on spec/macos-sigchain-v2 in GPT-6 Luna after the profile naming clarification. Confirm the latest head, monitor all checks to completion, and fix failures in scope without weakening tests. Commit and push fixes and recheck if needed. Do not merge, deploy or change settings. Report head and final status. This prompt is logged.
