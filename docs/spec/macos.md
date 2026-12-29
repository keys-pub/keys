# Keys for macOS

**Draft product specification.** Build a new Rust core and native Swift frontend. The first complete workflow is to exchange [contact files](history.md#4-contact-exchange), compare them in person, then encrypt and open an archive on two disconnected Macs. The same contacts can exchange one-time invitations for [MLS chats](groups.md). A first message can be prepared for an offline recipient who already handed over a package.

## Released baseline and proposed scope

The reference is the [v0.2.4 macOS release](https://github.com/keys-pub/app/releases/tag/v0.2.4), commit `2748c07`. This inventory uses source and published documentation. It does not assume the old network services still work. The [app package](https://github.com/keys-pub/app/blob/v0.2.4/package.json) bundles Electron and `keysd`. The [local RPC session](https://keys.pub/docs/specs/auth.html) uses an in-memory token until lock or service exit. The [main navigation](https://github.com/keys-pub/app/blob/v0.2.4/src/renderer/nav.tsx) has four destinations and a lock action.

| Area and reference | Released behavior | Proposed first release |
| --- | --- | --- |
| [Keys](https://github.com/keys-pub/app/tree/v0.2.4/src/renderer/key) | Generate EdX25519 or X25519, label, search, import, export and remove. Link an account and inspect history. | Create one owner key, a working signer and an Archive key. Show the stable identity ID and signed history. |
| [Identity](https://github.com/keys-pub/app/blob/v0.2.4/src/renderer/user/sign.tsx) | GitHub, Twitter, Reddit and HTTPS posting flows. | Exchange signed contacts, compare checkpoints and use local labels. Optionally publish, check and revoke [GitHub, GitLab and HTTPS claims](claims.md) directly. |
| [Crypto](https://github.com/keys-pub/app/tree/v0.2.4/src/renderer/encrypt) | Text and files, multiple recipients, sender selection, include self and sign options, decrypt, sign and verify. | Retain the workflows with [new message formats](messages.md). Offer MLS attachments, Archive export and standalone signatures. Keep conversations in separate direct and group views. |
| [Secrets](https://github.com/keys-pub/app/blob/v0.2.4/src/renderer/secrets/edit.tsx) | Passwords, generator, notes, search, edit and removal. | Local encrypted passwords and notes. Keep secrets out of exported contacts, chat metadata and diagnostics. |
| [Settings](https://github.com/keys-pub/app/blob/v0.2.4/src/renderer/settings/index.tsx) | General, Vault, Auth, FIDO2 and Debug. [Provisions](https://github.com/keys-pub/app/blob/v0.2.4/src/renderer/auth/provisions.tsx) include password, paper key and FIDO2. [Vault](https://github.com/keys-pub/app/blob/v0.2.4/src/renderer/vault/index.tsx) has opt-in sync and device enrollment. | Local unlock, lock policy, recovery and backup status. Defer cloud sync, hardware provisioning and authenticator management. Omit raw database browsing. |
| [Experimental routes](https://github.com/keys-pub/app/blob/v0.2.4/src/renderer/routes.tsx) | Wormhole is experimental. Channels is commented out. | Neither is a release dependency. Omit both. |

The new app has a separate identity and data container. No key, message, vault, chain, trust record or service from the previous product is accepted. Never open or modify the old app’s data.

## Architecture and trust boundaries

- **Rust** owns all application logic, key material, key rotation, vault state, restore, peer exchange, contact verification, chain replay, signing and encryption. Implement the app afresh using established cryptographic libraries. The old Go code is background material only. No runtime Go daemon, Electron renderer or localhost control port.
- **Swift** owns native windows, menus, sheets, keyboard commands, file panels, VoiceOver labels, progress and OS authentication prompts. Use a narrow in-process binding. Swift receives typed view models, opaque session and operation handles, and explicitly requested plaintext for display. Never pass raw private keys to Swift for cryptographic operations. Treat user-entered secrets as transient and suppress restoration of sensitive views.
- **Platform integration** uses [Keychain Services](https://developer.apple.com/documentation/security/keychain-services) for device-local protection with user-presence policy. Keep encrypted application data in an isolated app container. Expose only the platform operations needed to Rust. In-process boundaries improve ownership and testability. They do not isolate a compromised process.
- **Untrusted sources** include imported files, peer messages, contact labels, filenames and cache contents. Treat a lost backup, conflicting histories and interrupted writes as design cases. An actively compromised OS, stolen unlocked session or stolen owner key can defeat local protections.

### Interface contract

Rust provides asynchronous operations to unlock and lock, list public summaries, import and export, inspect a contact, compare checkpoints, rotate or retire keys, prepare or revoke a claim, check a public post, prepare recipients, process a text buffer or file stream, and manage secrets. Each operation returns an ID, typed progress and a terminal result. Provide cancellation. Translate stable error categories in Swift. Do not propagate untrusted peer strings into error dialogs.

A preparation handle binds the relevant profiles, their local policy revisions, exact key IDs, operation, input, selected mode, evidence snapshot, destination and session generation. Reconfirm after any change. Confirm once. Reject stale handles even if Swift reuses a view. Pass opened file handles where feasible, stage output privately and check input stability. Separate public metadata from sensitive outputs in memory and logs. Version the binding, encrypted store and export format independently of the public wire protocol.

## User journeys and acceptance criteria

### Set up, lock and recover

1. Start locked. Offer new local storage or restoration of a new-format backup. Explain which device and recovery material can restore access. Require a tested recovery path before treating a backup as complete.
2. Generate vault secrets with the OS random source. Use authenticated encryption for private records and bind record identity, type and schema to authentication. Keep key wrapping distinct from record encryption. No plaintext index of secrets. Reject unknown storage versions and authentication failures without overwriting data.
3. Lock on command, screen lock, sleep, quit and configurable inactivity. Invalidate handles first. Cancel outstanding work, discard staged plaintext, clear sensitive views and release key material. Clear only an unchanged app-owned clipboard item after the selected timeout. Do not promise erasure of copies taken by other apps.
4. Require fresh authorization for private export, recovery changes and destructive actions. There is no remote password reset. Show the consequences before any local reset. Explain that the recovery secret and encrypted backup must be stored separately. Keep the owner secret separately protected. Exclude it from routine working-key exports. Exclude MLS private state, KeyPackage secrets, pending attachment keys and transient plaintext from all backups, restoration, analytics and crash reports.
5. Before release, specify and review the exact vault and portable backup formats, password derivation parameters, Keychain access controls, restore tests and failure recovery. Disable unsupported import and export variants until covered. The sigchain format is unsuitable for secret storage.

**Pass condition.** Lock during decryption and unlock again. The old operation cannot deliver a result. A failed restore leaves the old store accessible and reports the specific missing credential or unsupported format without logging secrets.

### Create and manage an identity

- Show the full 88-character identity ID (`keys1…`), owner public key, working signer (`ksig1…`), Archive key, [working pair fingerprint](history.md#what-a-fingerprint-identifies), sequence, head, history and backup status. Allow copying and wrapping. Never authorize a truncated ID.
- Generate one owner key and separate working keys. Require a separate local authentication step before using the owner key. Offer offline custody using the same signed events. The signing device checks its journal, the proposed keys and the exact effect of the operation. A working signer cannot authorize a new key.
- [Rotate](history.md#3-state-transitions-and-recovery) both working keys together. Distinguish “Rotate on this Mac” from “Replace device or recover”. Default to replacement if custody or state continuity is uncertain. Display the signed choice and the affected chats on the owner’s trusted screen. Review pending transfers, test private-to-public correspondence, test decryption and commit the local state before handing out an updated bundle. Keep old Archive secrets for reading only if explicitly requested. Verify the new backup.
- Distinguish local removal, rotation and permanent retirement. A retirement has no effect on a peer until it reaches them. Show which files will be lost before deleting the last matching decryption key. Retain retirement and replacement records.
- For owner loss or suspected theft, follow [owner recovery](history.md#loss-or-theft). Explain that anyone holding an owner backup has the same signing authority. If control or journal continuity is uncertain, set up a new identity and compare it again.

**Pass condition.** Complete creation, rotation and retirement with one owner and no network. A working key cannot change history. A restored older copy cannot undo the rotation or retirement. Only a retained old Archive secret opens an earlier file.

### Exchange and verify a contact

Search saved contacts by local label or short ID. Offer “Copy ID” for the stable 88 characters and “Copy ID with keys” for the complete [self-contained ID](history.md#one-id-for-both-roles). Pasting the latter on a clean Mac supplies both public keys offline. Pasting an unknown short ID requests the complete contact. Never silently discard a damaged suffix. Offer “Export contact” and “Import contact” for the same [binary bundle](history.md#4-contact-exchange). A file can arrive by any chosen channel. Do not infer a person's name or trust from the channel, filename or label. Rust checks the whole bundle before presenting a confirmation.

| Evidence | What Swift shows | Permitted action |
| --- | --- | --- |
| Valid first import | “Compare with owner” with full profile, ID, decimal sequence and Base64url head | Compare against an independent trusted display. Confirm the exact checkpoint to enable personal use. |
| Compared contact | “Verified locally” with the compared checkpoint and latest observed checkpoint | Use the accepted working keys. Offer comparison again. Never claim global freshness. |
| Only claim changes | Show the new history head and unchanged key generation | Preserve existing approvals. Never clear “Keys changed” without comparison. |
| Valid rotation | “Keys changed” with old and new checkpoints | Disable the prior generation immediately. Compare before enabling the new one. |
| Older copy or replay | “Older copy” or “Already saved” | Keep the stored history. |
| Authenticated fork | “Conflicting history” | Freeze the identity and preserve both copies. Verify a replacement independently. |
| Retirement or superseded pin | “Historical only” | Permit inspection under local policy. Never reactivate through import. |
| Missing or invalid evidence | Reason for failure without unverified claims | Reject the input without changing the saved contact. |

**Pass condition.** Import the creation and rotation examples in both orders. Comparing just the ID cannot confirm a newer generation. A corrupt suffix has no partial effect. A different valid successor at a saved position blocks use.

### Public claims

- **Publish.** Choose GitHub Gist, GitLab personal snippet or HTTPS host. Follow the [publication steps](claims.md#publish). Rust validates the chosen resource, computes the exact disclosure and journals the signed event. Swift shows the site, handle and numeric account ID where applicable, destination, owner ID and what will become public before owner authentication. Copy the single line explicitly. Leave publishing and site credentials in the user's browser. Check the public result when requested.
- **Check.** Importing a contact makes no requests. Offer a separate “Check site” action for an explicitly selected locator. Show the destination first. Rust enforces [network and decoding rules](claims.md#check-a-site) and reports signed status, site observation with local check time, and personal comparison independently. Distinguish “Not checked”, “Unavailable”, “Post missing”, “Different post”, “Matched at…” and “Revoked by owner”. Never use a site name as an automatic recipient or change a saved label.
- **Revoke.** Show the original claim, commitment and destination if known. Explain that site deletion alone is insufficient. After owner confirmation allow offline withdrawal, export of an updated contact and optional replacement of the post. Keep old observations labeled as historical.

**Pass condition.** On an empty offline Mac paste the full ID and recover both public keys without enabling a send. Publish a test claim, recheck it, then remove site access and revoke offline. Import the newer contact on another Mac and replay the old post. It remains revoked. Repeat with a rename, reused handle, altered destination, offline check and unconfirmed key rotation. None of these actions can approve keys.

### Respond to a profile change

Show installed profiles and local restrictions in Settings. Allow “Block on this Mac” with local authentication, including when the affected provider cannot run. Apply it separately on other devices. Invalidate pending work in Rust. Preserve access to unaffected identities and [limited file recovery](transitions.md#existing-files-and-signatures). A false alarm requires separate authenticated review to resume.

Use [independent replacement](transitions.md#replacing-an-identity) for both planned upgrades and loss of trust. Show the exact old and new identities and compare the new checkpoint with the owner. Preserve the old entry as historical and start fresh conversations. Never redirect an existing thread.

**Pass condition.** Set up two disconnected Macs, compare contacts and replace an identity after a simulated year offline. Block a profile on one Mac. The other stays unchanged. Retry a prepared send after blocking, restarting, restoring and explicitly resuming. Reject the old confirmation each time.

### Encrypt, decrypt, sign and verify

- **Send a file** from a conversation or a file panel. Show the exact approved audience and distinguish group-only IDs from personally compared contacts before sending. Use [MLS attachments](messages.md#mls-attachments) for every transfer. If no matching chat exists, start a direct request or invite a group with explicit consent. Never use an expanded group when the user selected a private contact. No automatic fallback to Archive.
- Show encryption, local queueing, handoff and receipt of file bytes separately. Export alone cannot establish that anyone received the file. Reconfirm and re-encrypt if the audience or epoch changes. A missing attachment must leave subsequent chat messages available.
- **Save attachment** shows sender, original audience, size and expiry. Require a user action to accept the encrypted file from a peer or local copy. Verify the complete object before saving. Clear pending keys after success, dismissal or expiry. Lock wipes unwrapped keys and staging. Explain that an offline device or retained file key can expose a pending file. Do not promise single viewing or remote deletion.
- **Export Archive** is a separate action for a portable file or armored text outside a chat. Explain that anyone with a matching archive secret can open saved copies later. Default to signing. Reject duplicate recipients and let the user explicitly include the sender. Never label unsigned content as sender-authenticated.
- Sign with the selected identity’s active content key. Support attached and detached signatures. For detached verification select the original bytes separately. Preserve input bytes, including newline style. Show signer ID independently of any saved contact. A standalone signature without a pin verifies only the signing key.
- Show progress and cancellation for large files. Validate final authentication and end-of-stream before presenting success, releasing plaintext or atomically publishing output. Never overwrite the source. Require a destination choice for collisions and ignore untrusted embedded paths. Use plain text display without executing or fetching embedded content.

**Pass condition.** Prepare an attachment for a sleeping Mac. Transfer it later by file and save while the sender is disconnected. Repeat for an approved first request, a declined request, an expired object and a membership change during handoff. Test missing chunks, substitution, interrupted copies, full disk, destination collisions and cancellation. Failures leave no published partial output. Verify that Archive still opens without chat state and that a wrong detached file fails verification.

### Secrets and settings

Create, edit, filter and delete passwords and notes while unlocked. Generate passwords using the system random source with unbiased character selection. Mask secrets by default, require explicit reveal or copy and hide them on lock. Settings expose lock interval, clipboard timeout, backup verification date, storage version and redacted diagnostics. No background sync, secret telemetry or remote lookup. Verify that a known test secret never appears in logs, crash metadata, restored windows or public search.

## Conversations

Provide a native split view with a thread list, timeline and composer. Show pending invitations separately. The header identifies the peer or group and links to the locally authenticated roster. Expose keyboard actions and VoiceOver descriptions for invitation review, identity checks, group changes and interrupted delivery. Never show message contents in lock-screen notifications by default.

- **Direct.** Use [two-member MLS](groups.md) with a clear “Only you and Bob” header. Share a single-use KeyPackage privately with one compared peer. Show the intended inviter and roster before acceptance. Never open files or display content from an unaccepted request. Show “Waiting for handoff” until exported or transferred. Do not infer remote acceptance. Bind this shortcut to the exact two IDs and authenticated direct kind.
- **Rotate on this Mac.** Preserve the thread and its audience during a [planned credential change](groups.md#rotating-on-the-same-device). Pause sends and show the old and new working fingerprints. Compare the new checkpoint before resuming, or review the new group-only binding where permitted. If continuity fails, explain the replacement path. Never present recovery from a backup as an in-place update.
- **Add a person.** Offer “Turn this chat into a group” and “Start a separate group.” Explain who will see future messages and which history stays private. For [in-place expansion](groups.md#expanding-a-direct-chat), show all three people and which founder proposes and which commits. Pause sends during the proposal. If refused, resume only after the original audience is confirmed in a successor epoch.
- **At the boundary.** On the verified expansion commit, move the thread into groups, clear the direct shortcut, invalidate old confirmation handles and show a permanent membership marker in the timeline. Retain only locally available prior history above it. The new participant sees an empty earlier timeline. Suppress quotes, search previews, reply references and attachment links crossing this boundary. Reconfirm unsent text explicitly. A separate group starts empty and leaves the original direct chat available.
- **Groups.** Show authenticated joins, departures, removals, device changes and which current members are administrators. Explain at creation that a sole administrator must be available for every group membership change. Any current administrator may act when there are several. Distinguish personally compared contacts from group-only IDs. Require explicit roster review before sending to unfamiliar members. A two-member group still displays “Group” with the current member list. Starting a private message with a former participant must open or create a distinct direct conversation. Never infer privacy from count alone.
- **State.** Rust owns MLS state, credential checks, protected storage, the [peer outbox and local commit journal](groups.md#ordering-and-offline-delivery). Swift receives opaque thread handles, typed events and requested display text. Bind each send confirmation to the group ID, kind, epoch, confirmed transcript hash and roster. Persist exact ciphertext for retry. Erase the plaintext timeline on lock unless the user has explicitly enabled a separately reviewed local retention policy. Warn that saved history remains exposed to later local access. Never sync or back up MLS secrets or message keys. Use the latest accepted local contact information. Show “Checking group changes” while [processing competing Commits](groups.md#choosing-one-successor). Show only the accepted membership change in the timeline. For an omitted change, show what still needs action. Never claim that every peer has applied a local decision.
- **Reconnect.** Show “Catching up” for missing handshakes and “Repairing group” during [same-group recovery](reconnect.md). Rust compares available evidence and replaces stranded leaves in the background over a verified independent route. Pause affected sends, invitations and files. Keep the sidebar entry, group ID and local history. Show a boundary and any access changes. Never combine message histories across branches. Explain which removals were carried forward, which invitations need review and why an earlier delivery cannot be undone.
- **When recovery needs help.** Show the missing peer, evidence or approval. Offer an independent comparison of the group ID, epoch and epoch authenticator. Avoid automatic trust changes or replacement conversations. Keep the pending work separate from new sends. A stalled group must not block other conversations or independent archives.

**Pass condition.** Rotate on a trusted Mac with an offline peer and an offline group administrator. Keep the two conversation IDs and require fresh approval before use. Test a simultaneous removal and a missed device replacement. Neither can be undone by a routine rotation. Verify that a lost Mac requires a fresh join and receives no new epoch secrets after exclusion.

Expand a two-person chat with an offline draft pending. Alice and Bob see the same membership marker. Carol sees no earlier messages, and the old draft stays unsent. Repeat with a declined invitation. Send several messages to an offline peer after acceptance without consuming any further KeyPackages. Exchange the queued ciphertexts and handle duplicates and reordering. With Alice and Bob as administrators, put Alice offline and have Bob remove Carol while Dan is composing. Confirm that Alice catches up later, Dan's draft requires new approval and Carol cannot decrypt the new epoch. Have Alice and Bob independently remove different members while disconnected. Reconnect them over a verified direct chat. Verify both removals, one unchanged thread and group ID, fresh keys on the returning device and no automatic resend. Repeat with a conflicting Add. Confirm that a discarded invitation grants no membership on the continuing history. Test missing sponsors and interrupted recovery.

## Release sequence

1. Rehearse [profile replacement](transitions.md#required-rehearsal-before-release), isolated recovery and the [shared fixtures](conformance/README.md). Include a clean first launch with all networking denied.
2. Ship an internal build for direct contact exchange, rotation, restore, lock and file interoperability. Require keyboard and VoiceOver access to full IDs, checkpoints, errors and confirmations. Sign and notarize the macOS distribution and test an upgrade and interrupted restore.
3. Exercise invitation and file exchange via both a peer transport and user-selected files. Test missing recipients, duplicate imports, conflicting histories, full queues, one or all administrators offline and membership changes during a send. Measure per-device bandwidth and storage at the proposed group sizes.
4. Gate chat on independent MLS interoperability for direct chats, expansion and groups, rollback protection, crash recovery and key erasure. Verify that every required workflow has a path without a hosted dependency.
