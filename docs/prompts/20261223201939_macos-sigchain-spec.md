# Keys for macOS and sigchain v2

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
