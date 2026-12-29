# Keys.pub Protocol 2 specification

## User requests

keys.pub was inspired by Keybase but simplified to be more like PGP... I want v2 to be an improved version that can handle.. multiple devices (and losing them), group chats, hardware keys, passkeys (idk?), post quantum, room to handle weakened crypto from AI, using latest research, using sigchains for trust webs and starting simple then building up.  Is V2 doing this.. if you started over from scratch with this in mind would v2 be like it is now?

Ok lets redesign v2 with these recommendations in mind. Update the spec and whitepaper. Start with the simple single key and sigchain and build up from there. We don't need compatibility with the current draft.

## Delegated PR verification

Monitor the Protocol 2 redesign PR for keys-pub/keys on branch spec/protocol-2-devices with gh pr view spec/protocol-2-devices --repo keys-pub/keys --json number,headRefOid,statusCheckRollup. Follow every check through completion, including queued jobs, or confirm that no checks are configured. Fix in-scope failures only in /tmp/keys-protocol2.rGaPaG/spec, without weakening tests, commit and push any fixes and recheck the updated head. Do not merge, deploy, access credentials or change settings. Report the verified SHA and results. This prompt is already logged.
