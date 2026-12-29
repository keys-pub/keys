# Replacing a cryptographic profile

**A replacement is a new contact verification.** Bob gives Alice a new bundle. Alice checks it against Bob's trusted display and approves the change on her own device. The procedure also works if neither device is online and the old verifier no longer works.

| Event | Action |
| --- | --- |
| First working pair | Use `02` by default, or `06` for [trusted continuity](groups.md#rotating-on-the-same-device) in existing chats. Compare the new checkpoint. If the sole signing key may have been exposed, follow owner replacement instead. |
| Routine working-key rotation | The owner signs the [next event](history.md#3-state-transitions-and-recovery). The ID stays the same. [Planned rotation](groups.md#rotating-on-the-same-device) can update existing conversations on a trusted device. |
| Lost or exposed owner key | Stop using that identity. Independently verify a fresh one, even within the same profile. |
| Planned profile change | Install the reviewed successor and compare the new identity. Retire the old one while safe. |
| Loss of confidence in an algorithm | Block affected profiles locally. Verify fresh keys independently under an unaffected profile. |

These rules take precedence over ordinary identity, messaging, file and recovery rules. A disconnected user may miss a warning or retirement indefinitely. No new profile is assigned yet.

## One version, one profile

Version `01` fixes all algorithms, domains, lengths and acceptance rules. Changing even one of those after the profile is frozen for release requires a new reviewed profile. Keep the verifier for each profile isolated. No remote algorithm selection, trial decoding, downgrade on failure, or hash substitution inside an existing object. A larger digest alone cannot supply a trusted migration path.

Use the pinned profile, media type or explicit import choice to select exactly one installed reader. Check its internal version and authentication. A future profile needs distinct text prefixes and unambiguous file identification. It need not put its version at byte 48. Never search for a plausible version inside arbitrary bytes. Store profile and object type alongside every key, pin, checkpoint, outbox item, group, archive and verification result.

Maintain a release inventory of every dependency, including transitive uses inside providers. Track the affected security property, affected versions, owners, dependencies of the recovery path and the earliest period in doubt. This follows [NIST's guidance on crypto agility](https://csrc.nist.gov/pubs/cswp/39/upd1/considerations-for-achieving-crypto-agility/final) and [RFC 7696 §2.4](https://www.rfc-editor.org/rfc/rfc7696.html#section-2.4).

| Where wire profile `01` uses SHA-384 | What needs review or replacement |
| --- | --- |
| Identity and signer IDs, history heads and epochs | Pin comparison, key authorization, replay and retirement |
| Claim commitments and self-contained IDs | Owner, service, account, post, withdrawal and prefix checks |
| Content, leaf key and ciphertext hashes | Attribution of files, archive signatures, KeyPackages and attachments |
| MLS group policy, transcript, references and HKDF | Membership, message authentication, key schedule and pending welcomes |
| Archive HPKE with HKDF-SHA384 and file bindings | Key wrapping, signed headers, chunk context and previously distributed copies |
| Vaults, backups, TLS, software signing and provider dependencies | Inspect the actual deployment separately. Do not assume these layers are unaffected. |

A concern about one hash property does not establish that other uses, including HKDF, have failed. If safe uses cannot be separated confidently, **block the affected profile locally**. Never claim that previously sent data is necessarily exposed or necessarily safe.

## Local policy

Each installed profile is **allowed** or **blocked** on this device. An allowed profile remains usable under its normal rules without renewal. Elapsed time, clock changes, loss of connectivity and other people's choices cannot change this setting. An unsupported profile is unavailable. Never let a peer select a fallback.

- **Advisories are information.** The user may learn about a concern through researchers, software release notes, an offline copy or a contact. Check the evidence through independent sources. No advisory, signature, imported file or message can change local policy, install code or select a new pin. The protocol defines no advisory wire format or polling service.
- **Block locally.** Accept an explicit authenticated local action using the installed profile identifier. It must work without running that profile's cryptography, consulting a clock or looking up an identity. Cancel pending approvals, sends, transfers, claim operations and retries for that profile. Suppress trusted results and forbid new uses. Preserve access to unaffected profiles and [limited recovery](#existing-files-and-signatures). A block makes no statement to other devices. Apply it separately on each device.
- **Review before resuming.** After a false alarm, require an explicit, separately authenticated local decision based on independent review. Never reactivate a retired identity, revert a migrated contact, reinstate disputed trust or reuse pending work. If confidence has been lost, leave the profile blocked.
- **Separate scope.** A verified retirement closes one identity. A compromised owner should normally cause that identity alone to be quarantined. Neither action affects unrelated contacts.

### Commit and restore

1. Maintain a local revision for each profile. Advance it on every policy change. If storage fails or the revision would wrap, deny new use until safe recovery. Bind prepared work to the relevant profile revisions, identity and roster checkpoints, and session. A two-profile decision checks both revisions. Check before private key use and again immediately before committing, releasing data or retrying. Serialize release with local policy changes. A block followed by permission still invalidates earlier confirmations. Bytes already released cannot be recalled.
2. Persist local policy, owner journals, retired or superseded identities, observed and compared checkpoints, claim withdrawals, conflicts and the minimum accepted profile for each migrated contact. Protect these records against rollback separately from restorable vault data. Commit each decision atomically. Never relax a block, lower a contact's accepted profile or resurrect an earlier key from a backup.
3. A backup cannot prove it is current. If protected state is missing or inconsistent, withhold new trust and signing for affected records. Re-establish policy locally, compare contact checkpoints again and follow the [owner recovery rules](history.md#loss-or-theft). A clean install may create unrelated new local identities offline.

### Software updates

An owner can install a reviewed successor in advance or obtain it later, including on removable media. Authenticate the actual software through a trusted path independent of any affected primitives and prevent rollback. Keep an offline recovery procedure. Installation adds support for new formats. It cannot itself constitute consent to replace an identity, reset a block or repin a contact. A compromised installer could replace the verifier itself. If the software, provider or device is in doubt, recover on a clean device with independently verified software.

## Replacing an identity

Use the ordinary [contact exchange](history.md#4-contact-exchange) for all replacements. There is no redirect, chain of inherited trust or continuity certificate. A planned change and an emergency differ only in what remains safe to do with the old identity.

1. **Create.** Bob creates a fresh owner on a clean device, adds independent working keys if needed, tests recovery and exports the new identity's bundle. For an algorithm change use a newer, reviewed profile. For replacement in the same profile require a different owner key and ID. Never allow downgrade.
2. **Verify.** Alice selects the exact saved entry to replace and replays the new bundle under its own allowed profile. Reject a conflicting, retired or previously superseded destination. Independently compare the new profile, complete ID, sequence and full head. A familiar label, the old chat or an old signature cannot confirm the new keys.
3. **Confirm locally.** Bind approval to the saved entry, destination checkpoint and both local policy revisions. The source may be blocked. Use its saved data only to identify the entry, without invoking the affected cryptography. Atomically record the independent pin, mark the old entry historical and invalidate old pending work. Do not merge conversations, change recipients of queued data or override another pin.
4. **Finish.** Bob stops using the old identity. If the old key and algorithm are still trustworthy, he can send a signed retirement separately. It carries no replacement instructions. Each contact must update independently. If interrupted, keep incomplete replacements pending and any earlier block in force.

**Public claims.** Keep past [site observations](claims.md) with their original profile and owner. A surviving post cannot transfer approval or authorize a replacement. Use a fresh opening and new signature for each desired link. If safe, withdraw or retire old claims and distribute that history directly. A blocked profile stays blocked even if its old post is still visible. Removing a post remains possible without the old cryptography.

## Emergency after trust is lost

If confidence in SHA-384 is lost, Alice can block wire profile `01` immediately, even on a disconnected Mac. Preserve the original observations privately. An advisory alone cannot select a replacement. Verify new software independently, then follow the steps above. No old key or verifier is needed.

A later problem with an older profile does not invalidate a genuinely independent verification. If that comparison was skipped, relied on an affected channel, or was restored from uncertain state, require it again. A new profile protects future use. It cannot retrospectively restore lost confidentiality, authorship or integrity.

### Conversations and pending files

Create a new MLS group with a fresh group ID, policy, credentials, KeyPackages, state and secrets. Verify the new identities and have participants approve the roster and administrators again. Use new invitations for groups. Never carry old epoch secrets or history forward. [MLS ReInit](https://www.rfc-editor.org/rfc/rfc9420.html#section-11.2) links groups through a resumption PSK, so it is unsuitable as an independent restart here.

Cancel outstanding requests and transfers. Erase unused package secrets and pending attachment keys. Do not automatically resend drafts, messages, descriptors or ciphertext. After explicit review, send trusted original files as new attachments with new file keys. Keep any retained local history separate and clearly labeled. Items in transit may be lost.

### Existing files and signatures

- **Offline access.** With an allowed profile, saved archives remain readable offline with the retained private key, regardless of how long the device has been disconnected. Enforce the original framing, length, tag and signature checks. Never fetch remote material or infer current identity status. Mark results as historical.
- **Blocked profile.** Isolate affected files. Only an independently reviewed recovery reader may attempt local extraction when safe. Never bypass a failed original check. Treat any extracted bytes as untrusted, suppress active previews and prohibit automatic import, signing or sharing. Some files may have to remain inaccessible.
- **Replace copies.** Start from independently verified originals. Verify the new recipients and encrypt again under the new profile with fresh keys. Test reopening before deleting anything. Rewrapping an old file key preserves old dependencies. Previous copies remain outside the sender's control.
- **Signatures and backups.** A signature alone supplies no trusted creation time. Retain the original evidence, mark disputed verification explicitly and obtain a new signature on independently confirmed content when needed. Migrate vaults and backups separately, with a tested restore. Never restore disabled keys for new use.

## Required rehearsal before release

Build a second, independently reviewed test profile and exercise a complete migration before relying on the mechanism. Maintain an inventory and a tested replacement plan for every critical primitive. Require an incident drill for each release and after provider or trust-anchor changes. Disconnect two Macs before first use. Rehearse local enrollment, a long offline interval, direct replacement, stale backups, an interrupted replacement, a missing old provider and an affected updater. Test a local block with the old provider unavailable. Measure recovery time and identify files that could not be recovered. Use aggregate test data without contact identifiers.

The [executable checks](conformance/README.md#profile-transitions) validate framing, approvals and local decisions. They do not implement a production successor, independent human verification, rollback-resistant storage or incident detection.
