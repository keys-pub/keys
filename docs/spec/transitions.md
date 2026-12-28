# Replacing a cryptographic profile

**The user decides which installed profiles to trust on this device. The administrators of a public identity decide when to move it. Each contact decides whether to accept the new pin.** No service can change a device's profile policy through the protocol. It needs no renewal, mandatory update check or network request.

Suppose Alice kept her Mac offline for a year. She can still sign as her local identity, create an archive for a directly verified local contact and open a saved archive. If Bob has new keys, they can compare them in person. A file from Bob alone cannot tell her whether his public identity has since changed.

| Situation | How to proceed | Network requirement |
| --- | --- | --- |
| Local contacts, including after an incident | [Compare the new identity directly](#offline-replacement) and pin it independently. | None, with the destination software installed. |
| Public contacts, both profiles still trusted | [Verify the move](#planned-move-while-both-profiles-are-trustworthy) and approve the new pin. | Ordinary fresh public history checks at the time of use. |
| Old profile no longer trusted | [Block it locally](#emergency-after-trust-is-lost) and establish new trust independently. | Blocking works offline. Public use still requires checks under the new profile. |

These rules take precedence over ordinary identity, messaging, file and recovery rules. A disconnected user may miss a warning or a retirement indefinitely. An unlimited offline lifetime gives up any guaranteed deadline for learning about a problem.

## One version, one profile

Version `01` fixes all algorithms, domains, lengths and acceptance rules. Changing even one of those after publication requires a new reviewed profile. Keep the verifier for each profile isolated. No remote algorithm selection, trial decoding, downgrade on failure, or hash substitution inside an existing object. A larger digest alone cannot supply a trusted migration path.

Use the pinned profile, route, media type or explicit import choice to select exactly one installed reader. Check its internal version and authentication. A future profile needs distinct text prefixes, routes and unambiguous file identification. It need not put its version at byte 48. Never search for a plausible version inside arbitrary bytes. Store profile and object type alongside every key, pin, checkpoint, outbox item, group, archive and verification result.

Maintain a release inventory of every dependency, including transitive uses inside providers. Track the affected security property, affected versions, owners, dependencies of the recovery path and the earliest period in doubt. This follows [NIST's guidance on crypto agility](https://csrc.nist.gov/pubs/cswp/39/upd1/considerations-for-achieving-crypto-agility/final) and [RFC 7696 §2.4](https://www.rfc-editor.org/rfc/rfc7696.html#section-2.4).

| Where SHA-384 is used in version 1 | What needs review or replacement |
| --- | --- |
| Identity and signer IDs, history heads and epochs | Identity discovery, pinned continuity, account proofs and key authorization |
| Witness request commitments and signed observations | Freshness and rollback decisions, even with five matching signatures |
| Content, leaf key and ciphertext hashes | Attribution of files, archive signatures, KeyPackages and attachments |
| MLS group policy, transcript, references and HKDF | Membership, message authentication, key schedule and pending welcomes |
| Archive HPKE with HKDF-SHA384 and file bindings | Key wrapping, signed headers, chunk context and previously distributed copies |
| Vaults, backups, TLS, software signing and provider dependencies | Inspect the actual deployment separately. Do not assume these layers are unaffected. |

A concern about one hash property does not establish that other uses, including HKDF, have failed. If safe uses cannot be separated confidently, **block the affected profile locally**. Never claim that previously sent data is necessarily exposed or necessarily safe.

## Local policy

Each installed profile is **allowed** or **blocked** on this device. An allowed profile remains usable under its normal rules without renewal. Elapsed time, clock changes, loss of connectivity, server responses and other people's choices cannot change this setting. An unsupported profile is unavailable. Never let a peer select a fallback.

- **Advisories are information.** The user may learn about a concern through researchers, software release notes, an offline copy or a contact. Check the evidence through independent sources. No advisory, signature, witness vote, imported file or message can change local policy, install code or select a new pin. The protocol defines no advisory wire format or polling service.
- **Block locally.** Accept an explicit authenticated local action using the installed profile identifier. It must work without running that profile's cryptography, consulting a clock or looking up an identity. Cancel its pending approvals, sends, downloads and retries. Suppress current trust badges and forbid new uses, including following a Move. Preserve access to unaffected profiles and [limited recovery](#existing-files-and-signatures). A block makes no statement to other devices. Apply it separately on each device.
- **Review before resuming.** After a false alarm, require an explicit, separately authenticated local decision based on independent review. Never reactivate a retired identity, revert a migrated contact, reinstate disputed trust or reuse pending work. If confidence has been lost, leave the profile blocked.
- **Separate scope.** An authenticated retirement or Move ends one identity. It cannot block the profile or retire any other identity. Witnesses can withhold public service, but they have no power over local keys or offline use. Block a compromised identity separately when the problem is limited to that identity.

### Commit and restore

1. Maintain a local revision for each profile. Advance it on every policy change. If storage fails or the revision would wrap, deny new use until safe recovery. Bind prepared work to the relevant profile revisions, identity and roster checkpoints, and session. A two-profile decision checks both revisions. Check before private key use and again immediately before committing, releasing data or retrying. Serialize release with local policy changes. A block followed by permission still invalidates earlier confirmations. Bytes already released cannot be recalled.
2. Persist policy, retired identities, contact pins, the minimum accepted profile for each migrated contact, and the origin of each pin. For inherited trust retain the chain of source profiles, pins, checkpoints and local policy revisions back to the last independent verification. Preserve these local records when removing an obsolete verifier. Protect these records against rollback separately from restorable vault data. Commit each decision atomically. Never let a backup lower a contact's accepted profile, replace its pin or relax a block.
3. Restore cannot prove that an old backup is current. If protected state is missing or inconsistent, withhold new trust and signing for the affected records. Re-establish policy locally and verify those records independently, using direct comparison for local contacts and fresh evidence for public ones. A clean install may create unrelated new local identities offline. Do not treat an old installation as new to bypass a restriction.

### Earlier moves

An ordinary retirement or removal of old code leaves completed moves intact. Once accepted, a new pin does not need an old server, executable or periodic check. Before using an inherited pin, compare its recorded dependencies with the saved local policy revisions. If a source becomes suspect, a revision changes or a dependency is missing, suspend affected trust and cancel pending work, including work under later profiles. This applies transitively until the next independent verification.

For example, if Bob moved from 1 to 2 and then to 3, Alice's local block on 1 calls both links into question. If Alice independently verified Bob at 2, her trust in 3 no longer depends on 1. She can also verify 3 directly today, keeping the old history solely as evidence.

### Software updates

An owner can install a reviewed successor in advance or obtain it later, including on removable media. Authenticate the actual software through a trusted path independent of any affected primitives and prevent rollback. Keep an offline recovery procedure. Installation adds support for new formats. It cannot itself constitute consent to move an identity, reset a block or repin a contact. A compromised installer could replace the verifier itself. If the software, provider or device is in doubt, recover on a clean device with independently verified software.

## Offline replacement

For **local-only contacts**, use the destination profile's ordinary [direct exchange](macos.md#manage-identities-and-rotate-keys). No public link, witness receipt, signature by the old identity or new migration file type is required. This path works even if the old verifier cannot run.

1. Bob creates a fresh local identity under an allowed, later profile with independent keys. He exports its public bundle. Alice imports it using that profile's bounded reader, replays its entire authenticated history and checks that it is active. Reject a conflicting pin, fork, regression or previously retired identity.
2. Alice compares the destination profile, complete identity ID, sequence and full history head against Bob's current trusted display in person or through a separate authenticated channel. Include the head because the ID is unchanged by a working-key rotation. Comparing two values from the same file proves nothing. Missing or mismatched evidence leaves the new identity untrusted.
3. Alice explicitly confirms the replacement. Bind her approval to the exact saved entry, compared destination and both local policy revisions. The saved source may be blocked. Use it only to identify the entry being replaced. Save the independent destination pin and checkpoint, mark the old entry historical and invalidate pending work for it in one transaction. Never overwrite the original evidence. The new contact is local only, with unknown subsequent freshness. Repeating this exchange with one contact cannot update anyone else.
4. Bob stops using the old identity on his own devices. If the old profile remains trusted he can also distribute an ordinary signed retirement. Contacts who never receive it may still use outdated keys. Independently verify all future changes.

Never turn an existing public contact into a local one to bypass a failed lookup. A public user can prepare new keys and compare them offline. Keep the public replacement pending until its required public checks succeed.

## Planned move while both profiles are trustworthy

For a planned public migration, use one final [history operation](history.md#3-state-transitions-and-recovery), `08` (Move). The old identity ends permanently. The successor has a different version, fresh keys, a new ID and its own verified history. The immutable link is public. Offer independent enrollment with no public link for people who do not want this association.

```
arg         = targetProfile[1] || targetR0
Pmove       = I[48] || 01 || mask[1] || u64(seq) || prev[48] || 08 || arg
acceptInput = D("accept-move") || 01 || R0[3936] || Pmove
```

The first `01` after the acceptance domain identifies the source profile. R0 is the exact initial source descriptor saved with the pin. `targetR0` is the entire canonical initial public descriptor of the new identity. Derive it from the new public keys before creation. It must be independent of the acceptance and all signatures. Use the remaining authenticated argument bytes, 1–11,436 bytes under the 16,384-byte frame cap. Require a later version in `02` through `ff`. Versions never wrap or repeat. If the destination cannot fit, use independent enrollment. Version 1 currently has **no production successor**.

1. **Prepare.** With both profiles allowed, verify fresh source history from a settled checkpoint. Resolve pending changes, freeze ordinary use of this identity alone and generate fresh destination keys. The owners review the complete destination descriptor, source, profile numbers, signer slots and public link. Journal the exact proposed Pmove. Recheck the policy before each approval.
2. **Obtain destination consent.** A compatible destination profile must authenticate exactly one `acceptInput` under its founding authority as part of its signed creation. It includes the exact Pmove bytes before either source signature exists. This avoids circular signatures and commits to the new descriptor itself. Verify destination enrollment, custody, approval and a fresh destination checkpoint under that profile. A new identity cannot claim its predecessor unilaterally.
3. **Close the source.** Two current source administrators independently check that destination proof and approve Pmove as a normal history prefix. Publish and obtain five fresh matching witness receipts for its exact sequence and head. A version 1 reader that understands only the outer Move framing must still apply the retirement. It treats unknown destination bytes as opaque and grants them no trust. Reject malformed framing, early or stale sequence, a wrong predecessor, or any event after the terminal event.
4. **Confirm locally.** Independently verify the complete pinned source and current destination histories, their two approval sets, and the exact reciprocal binding. Require a live destination, fresh public evidence and both local profiles allowed at the time of the decision. Show both identities and obtain explicit confirmation. Persist the destination pin, both checkpoints, the source retirement and the minimum accepted profile for this contact in one transaction. A valid witnessed Move closes the old identity even if the new identity is unsupported, unconfirmed or unavailable. Do not silently redirect contacts, merge histories or transfer proof badges. Publish and check new account evidence.
5. **Handle interruption.** Retain the exact pending bytes and retry idempotently only while permitted. Never re-sign a competing move. A published destination without a verified terminal source event has no inherited trust. If evidence expires, refresh it on demand. If the source becomes untrustworthy, abandon continuity and use independent verification. A completed link can be restored only from rollback-protected trusted state. Never switch back to the source because a peer lacks an upgrade.

All validators enforce normal signature, sequence, fork and quorum rules. While the source is trusted, a terminal event can be checked offline as historical evidence. For a public link, obtain fresh evidence under each profile at confirmation. Cached receipts never establish current public status. If a pending append cannot settle, wait or enroll independently. Never allow uncertainty to authorize a competing history.

## Emergency after trust is lost

Suppose confidence in SHA-384 is lost before Bob has moved. Alice can block version 1 immediately, even on a disconnected Mac. She can preserve Bob's public keys without trusting them to select his replacement. Bob's own decision and every other user's decision are separate.

1. **Contain.** Block affected profiles locally. Preserve original bytes and prior observations privately for review. Operators independently decide when to stop serving affected operations. Service availability or refusal conveys no authority to a client.
2. **Re-establish trust.** Install a reviewed unaffected profile through an independent channel. Each owner enrolls fresh keys on clean devices. Compare the new identity over an authenticated channel outside the affected system, such as an in-person comparison. Follow the [offline replacement](#offline-replacement) rules for local contacts. For public use require fresh checks under the new profile, including custody and new account evidence where applicable. The old network need not exist. Never bootstrap solely from a matching name, old key ID, old chat, a newly supplied old signature, or an old quorum. Even saved raw administrator keys alone cannot establish that no later revocation occurred.
3. **Review [earlier moves](#earlier-moves).** Independently verify affected pins again. A backup date, local timestamp or newly presented old signature cannot establish that a move completed before the incident. Never reinstate a disputed pin just because a warning was withdrawn. Independently established, unaffected pins remain usable.
4. **Replace dependent state.** Follow the rules below. A migration can secure future use. It cannot retroactively restore secrecy, authorship or integrity of previously affected data.

### Conversations and pending files

Create a new MLS group with a fresh group ID, policy, credentials, KeyPackages, state and secrets. Verify the new identities and have participants approve the roster and administrators again. Use new invitations for groups. Never carry old epoch secrets or history forward. [MLS ReInit](https://www.rfc-editor.org/rfc/rfc9420.html#section-11.2) links groups through a resumption PSK, so it is unsuitable as an independent restart here.

Cancel outstanding requests and uploads. Erase unused package secrets and pending attachment keys. Do not automatically resend drafts, messages, descriptors or ciphertext. After explicit review, send trusted original files as new attachments with new file keys. Keep any retained local history separate and clearly labeled. There is no guarantee of delivery across a cutoff.

### Existing files and signatures

- **Offline access.** With an allowed profile, saved archives remain readable offline with the retained private key, regardless of how long the device has been disconnected. Enforce the original framing, length, tag and signature checks. Never fetch remote material or infer current identity status. Mark results as historical.
- **Blocked profile.** Isolate affected files. Only an independently reviewed recovery reader may attempt local extraction when safe. Never bypass a failed original check. Treat any extracted bytes as untrusted, suppress active previews and prohibit automatic import, signing or sharing. Some files may have to remain inaccessible.
- **Replace copies.** Start from independently verified originals. Verify the new recipients and encrypt again under the new profile with fresh keys. Test reopening before deleting anything. Rewrapping an old file key preserves old dependencies. Previous copies remain outside the sender's control.
- **Signatures and backups.** A signature alone supplies no trusted creation time. Retain the original evidence, mark disputed verification explicitly and obtain a new signature on independently confirmed content when needed. Migrate vaults and backups separately, with a tested restore. Never restore disabled keys for new use.

## Required rehearsal before release

Build a second, independently reviewed test profile and exercise a complete migration before relying on the mechanism. Maintain an inventory and a tested replacement plan for every critical primitive. Require an incident drill for each release and after provider or trust-anchor changes. Disconnect two Macs before first use. Rehearse local enrollment, a long offline interval, direct replacement, stale backups, an interrupted public move, a missing old service and an affected updater. Test a local block with the old provider unavailable. Measure recovery time and identify files that could not be recovered. Use aggregate test data without contact identifiers.

The [executable checks](conformance/README.md#profile-transitions) validate framing, approvals and local decisions. They do not implement a production successor, independent human verification, rollback-resistant storage or incident detection.
