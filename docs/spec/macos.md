# Keys.pub Protocol 2 for macOS

**Draft product specification.** Build a new Rust core and native Swift frontend. The first workflow is to create one signing key, sign a document and verify it with a [contact file](history.md#contact-exchange) on a second, disconnected Mac. That Mac needs no identity of its own to verify. For chat, grant an independent device signer once, then issue conversation-specific credentials. Authorize Archive decryption separately. A recipient can be offline for the first message if the sender already holds the required invitation and unused package.

## From Keys.pub Protocol 1 to Protocol 2

[Keys.pub Protocol 1](https://keys.pub/v1/) binds a sigchain to one signing key. Its key identifier contains the public key. Protocol 2 keeps a single signed history for each owner and gives each conversation its own keys.

| Area | Protocol 1 | Protocol 2 requirements |
| --- | --- | --- |
| [Keys](https://keys.pub/docs/specs/keys.html) | A `kex` ID supplies the signing key and enables conversion to an encryption key. A `kbx` ID supplies only an encryption key. | Create one key and one history. Show one stable identity ID. Enroll each device deliberately. Keep owner custody, chat membership and durable file access distinct. |
| [Identity](https://keys.pub/docs/specs/user.html) | A public proof and a signed chain entry connect an account to a key. A [directory](https://keys.pub/docs/webapi/user.html) helps find candidates. | Exchange signed contacts, compare checkpoints and use local labels. Optionally publish, check and revoke [GitHub, GitLab and HTTPS claims](claims.md) directly. |
| [Files and messages](https://keys.pub/docs/lib/saltpack.html) | Saltpack provides signing, encryption and signcryption, including multi-recipient files. | Support text and files with [standalone signatures, MLS attachments and Archive](messages.md), including explicit recipient and sender choices. Keep direct and group conversations separate. |
| [Local authorization](https://keys.pub/docs/specs/auth.html) | Unlocking the local service issues a token for later calls. | Keep private state and single-use approvals in the Rust core. Provide local unlock, lock policy, recovery and backup status. |
| [Vault](https://keys.pub/docs/specs/vault.html) | The experimental design separates encryption of stored entries from optional encrypted synchronization. | Store encrypted passwords and notes locally. Keep secrets out of contacts, chat metadata and diagnostics. Separate a hardware signer from an optional unlock provider. Defer cloud sync and authenticator management. Omit raw database browsing. |
| [Peer communication](https://keys.pub/docs/specs/wormhole.html) | The preliminary tunnel uses a Noise handshake between two peers. | Use [MLS](groups.md) for both direct and group messages. No dependency on the earlier tunnel or rendezvous service. |

Keep Protocol 2 identities and storage independent. Do not import Protocol 1 keys, messages, vaults, chains or trust records. Do not include a compatibility reader or require a legacy service. Leave existing data untouched.

## Architecture and trust boundaries

- **Rust** owns all application logic, key material, key rotation, vault state, restore, peer exchange, contact verification, chain replay, signing and encryption. Implement the app afresh using established cryptographic libraries. Keep the binding in process, with no runtime Go daemon, Electron renderer or localhost control port.
- **Swift** owns native windows, menus, sheets, keyboard commands, file panels, VoiceOver labels, progress and OS authentication prompts. Use a narrow in-process binding. Swift receives typed view models, opaque session and operation handles, and explicitly requested plaintext for display. Never pass raw private keys to Swift for cryptographic operations. Treat user-entered secrets as transient and suppress restoration of sensitive views.
- **Platform integration** uses [Keychain Services](https://developer.apple.com/documentation/security/keychain-services) for device-local protection with user-presence policy. Keep encrypted application data in an isolated app container. Expose only the platform operations needed to Rust. In-process boundaries improve ownership and testability. They do not isolate a compromised process.
- **Untrusted sources** include imported files, peer messages, contact labels, filenames and cache contents. Treat a lost backup, conflicting histories and interrupted writes as design cases. An actively compromised OS, stolen unlocked session or stolen owner key can defeat local protections.

### Signing providers

[Hardware policy](devices.md#hardware-and-passkeys) is part of setup. Bind each key to a provider, public bytes, role, supported operation and opaque handle. Rust constructs the complete typed signing input and decides whether it is authorized. A narrow native adapter may request platform user presence and call CryptoKit. Verify the returned signature against the pinned public key and exact request in Rust before use. Never request private signing bytes from a non-exportable provider. Reject unexpected providers, changed keys, prehash-only APIs, a locked or missing token, cancelled prompts and a successful call returning a nonmatching signature.

Label “Hardware signer”, “Software signer protected by local unlock” and “Passkey unlock” distinctly. A removable authenticator supporting only WebAuthn is not an ML-DSA signer. No unlock event can enroll a device or replace an owner. Do not require a website login. Offer a hardware-only owner only after explaining its loss consequences. An offline owner kept separate from a hardware-backed device signer is the recommended protected setup. Test provider loss on a second machine before claiming recovery support.

### Interface contract

Rust provides asynchronous operations to unlock and lock, list public summaries, import and export, inspect a contact, compare checkpoints, request a device proof, grant or revoke devices and Archive keys, retire an identity, introduce a person, withdraw an introduction, prepare or revoke a claim, check a public post, prepare recipients, process a text buffer or file stream, and manage secrets. Each operation returns an ID, typed progress and a terminal result. Provide cancellation. Translate stable error categories in Swift. Do not propagate untrusted peer strings into error dialogs.

A preparation handle binds the relevant profiles, their local policy revisions, exact key IDs, operation, input, selected mode, evidence snapshot, destination and session generation. Reconfirm after any change. Confirm once. Reject stale handles even if Swift reuses a view. Pass opened file handles where feasible, stage output privately and check input stability. Separate public metadata from sensitive outputs in memory and logs. Version the binding, encrypted store and export format independently of the public wire protocol.

## User journeys and acceptance criteria

### Set up, lock and recover

1. Start locked. Offer new local storage or restoration of a new-format backup. Explain which device and recovery material can restore access. Require a tested recovery path before treating a backup as complete.
2. Generate vault secrets with the OS random source. Use authenticated encryption for private records and bind record identity, type and schema to authentication. Keep key wrapping distinct from record encryption. No plaintext index of secrets. Reject unknown storage versions and authentication failures without overwriting data.
3. Lock on command, screen lock, sleep, quit and configurable inactivity. Invalidate handles first. Cancel outstanding work, discard staged plaintext, clear sensitive views and release key material. Clear only an unchanged app-owned clipboard item after the selected timeout. Do not promise erasure of copies taken by other apps.
4. Require fresh authorization for private export, recovery changes and destructive actions. There is no remote password reset. Show the consequences before any local reset. Explain that the recovery secret and encrypted backup must be stored separately. Keep the owner secret separately protected. Exclude it from routine exports. Exclude MLS private state, KeyPackage secrets, pending attachment keys and transient plaintext from all backups, restoration, analytics and crash reports.
5. Before release, specify and review the exact vault and portable backup formats, password derivation parameters, Keychain access controls, restore tests and failure recovery. Disable unsupported import and export variants until covered. The sigchain format is unsuitable for secret storage.

**Pass condition.** Lock during decryption and unlock again. The old operation cannot deliver a result. A failed restore leaves the old store accessible and reports the specific missing credential or unsupported format without logging secrets.

### Create and manage an identity

- **Create key.** Generate [one owner and one signed Create](history.md#start-with-one-key). Offer “Sign a document” and “Copy contact”. Show the full 88-character ID, direct signing status, latest checkpoint, owner custody and backup status. Make no network requests. A verifier needs no setup of their own identity. A direct signature unlocks the owner and requires explicit authorization of the document.
- **Protect this identity.** Offer a separate owner and [one writer](devices.md#one-writer) before everyday use. Distinguish a tested recovery plan from a copy of the secret. Show “Owner also on this Mac” if applicable. Never imply loss protection merely because another device is listed.
- **Add device.** Show the actual owner, signing key, pairing digest and rights on both screens. First enrollment ends direct document signing permanently. Warn if the device is chat-only and no everyday document signer remains. Follow the [enrollment proof](devices.md#enroll-one-device), commit durably and offer to share the new contact. Do not admit it to conversations automatically. List each grant and current conversations. Local device labels stay private.
- **Receive Archives.** Explicitly generate a separate recipient key, choose separate custody or an exact device and test a round trip. Show which grants close together. Warn before deleting the last decryption secret. Keep a withdrawn recipient secret for reading only on deliberate request.
- **Lost device.** Show which authority may be exposed. Require independent owner access and current history for withdrawal. Show each affected chat as “Needs removal”, “Removed locally” or “Waiting for evidence” until resolved. Distinguish losing device access, losing history, losing an Archive key and [owner compromise](devices.md#losing-a-device). A local reset never signs a withdrawal.
- **Retire.** Require explicit confirmation on the owner writer. Keep retirement and successor records. Offline peers can miss the event.

**Pass condition.** Sign and verify on disconnected machines. Enroll the first signer during an outstanding owner signature confirmation and reject the stale handle. Add a chat-only phone. Verify that it cannot sign documents, grant keys or read the Mac's old Archives. Withdraw the Mac with the phone still usable. Removing the phone too must never restore direct owner signing.

### Exchange and verify a contact

Offer “Copy ID” for local lookup and “Copy ID with keys” for the [self-contained contact](history.md#contact-exchange). Indicate what a shared history discloses. Verify locally first. Require independent comparison of full I, sequence and head. Show observed versus compared checkpoints, known withdrawals, current approved devices and purpose-specific Archive recipients. Allow comparison by accessible text or an independent scan. Never accept a truncated display. Search by local label or exact ID. A failed import does not change the pin.

| Observation | Display and action |
| --- | --- |
| First valid copy | “Compare with owner”. No implied trust. |
| Valid extension | Advance observed state, close withdrawn grants immediately and show new devices for review. Unrelated grants keep their own decisions. |
| Shorter or identical | “Older copy” or “Already saved”. Keep the latest state. |
| Conflicting signed histories | Freeze and retain both. [Verify a new identity](transitions.md#replacing-an-identity) independently. |
| Retired or superseded | “Historical only”. Never reactivate via restore. |

**Pass condition.** Import successive grants and withdrawals in both orders. Reject a damaged suffix without falling back to its short ID. A later introduction or claim cannot clear a device review. A forged unrelated file never freezes a known contact.

### Introductions

Keep “Compared with Carol” distinct from “Introduced by Alice for Orchard”. Show both when applicable. Expose the certified checkpoint, latest observations, exact scope, issuer and withdrawal status. Require a directly compared issuer and separate local decision to rely on them. Obtain consent before disclosure and warn that recipients can forward the evidence. Offer withdrawal by commitment even after losing the opening. Removing local trust creates no public record.

**Pass condition.** Import [an introduction](introductions.md) offline. A second hop through Carol must fail without a separate decision. Confirm that withdrawal, conflicting evidence, wrong scope, a stale backup or issuer replacement cannot silently create personal trust.

### Public claims

- **Publish.** Choose GitHub Gist, GitLab personal snippet or HTTPS host. Follow the [publication steps](claims.md#publish). Rust validates the chosen resource, computes the exact disclosure and journals the signed event. Swift shows the site, handle and numeric account ID where applicable, destination, owner ID and what will become public before owner authentication. Copy the single line explicitly. Leave publishing and site credentials in the user's browser. Check the public result when requested.
- **Check.** Importing a contact makes no requests. Offer a separate “Check site” action for an explicitly selected locator. Show the destination first. Rust enforces [network and decoding rules](claims.md#check-a-site) and reports signed status, site observation with local check time, and personal comparison independently. Distinguish “Not checked”, “Unavailable”, “Post missing”, “Different post”, “Matched at…” and “Revoked by owner”. Never use a site name as an automatic recipient or change a saved label.
- **Revoke.** Show the original claim, commitment and destination if known. Explain that site deletion alone is insufficient. After owner confirmation allow offline withdrawal, export of an updated contact and optional replacement of the post. Keep old observations labeled as historical.

**Pass condition.** On an empty offline Mac import a one-key ID. Verify a signed claim without creating a key. Paste a later full ID and inspect the device grants without enabling a send. Publish a test claim, recheck it, then remove site access and revoke offline. Import the newer contact on another Mac and replay the old post. It remains revoked. Repeat with a rename, reused handle, altered destination, offline check and an unreviewed new device. None of these actions can approve keys.

### Respond to a format change

List identity, document, Archive and chat formats independently. Show shared dependencies and the affected actions before “Block on this Mac”. Local authentication must work with the selected provider disabled. Never accept policy changes from peers. Show pending work cancelled by the change. Offer independent verification for a new identity and never map an old name automatically.

**Pass condition.** Rehearse [purpose-specific changes](transitions.md#required-rehearsal-before-release) offline. Simulate a common dependency being unavailable and restore an older backup. Never fall back, release a stale approval or overwrite a block. On a second disconnected device the choice remains local.

### Encrypt, decrypt, sign and verify

- **Send a file** from a conversation or a file panel. Show the exact approved audience and distinguish group-only IDs from personally compared contacts before sending. Use [MLS attachments](messages.md#mls-attachments) for every transfer. If no matching chat exists, start a direct request or invite a group with explicit consent. Never use an expanded group when the user selected a private contact. No automatic fallback to Archive.
- Show encryption, local queueing, handoff and receipt of file bytes separately. Export alone cannot establish that anyone received the file. Reconfirm and re-encrypt if the audience or epoch changes. A missing attachment must leave subsequent chat messages available.
- **Save attachment** shows sender, original audience, size and expiry. Require a user action to accept the encrypted file from a peer or local copy. Verify the complete object before saving. Clear pending keys after success, dismissal or expiry. Lock wipes unwrapped keys and staging. Explain that an offline device or retained file key can expose a pending file. Do not promise single viewing or remote deletion.
- **Export Archive** is a separate action for a portable file or armored text outside a chat. Explain that anyone with a matching archive secret can open saved copies later. Default to signing. If the sender lacks document rights, offer setup or require explicit unsigned export. Never silently omit the signature. Select exact Archive grants, including any recovery key or sender copy, and reject duplicates. Never label unsigned content as sender-authenticated.
- Sign with the [authorized signer](messages.md#signed-content) for that operation. Support attached and detached signatures. For detached verification select the original bytes separately. Preserve input bytes, including newline style. Show signer ID independently of any saved contact. A standalone signature without a pin verifies only the signing key.
- Show progress and cancellation for large files. Validate final authentication and end-of-stream before presenting success, releasing plaintext or atomically publishing output. Never overwrite the source. Require a destination choice for collisions and ignore untrusted embedded paths. Use plain text display without executing or fetching embedded content.

**Pass condition.** Prepare an attachment for a sleeping Mac. Transfer it later by file and save while the sender is disconnected. Repeat for an approved first request, a declined request, an expired object and a membership change during handoff. Test missing chunks, substitution, interrupted copies, full disk, destination collisions and cancellation. Failures leave no published partial output. Verify that Archive still opens without chat state and that a wrong detached file fails verification.

### Secrets and settings

Create, edit, filter and delete passwords and notes while unlocked. Generate passwords using the system random source with unbiased character selection. Mask secrets by default, require explicit reveal or copy and hide them on lock. Settings expose lock interval, clipboard timeout, backup verification date, storage version and redacted diagnostics. No background sync, secret telemetry or remote lookup. Verify that a known test secret never appears in logs, crash metadata, restored windows or public search.

## Conversations

Provide a native split view with a thread list, timeline and composer. Show pending invitations separately. The header identifies the peer or group and links to the locally authenticated roster. Expose keyboard actions and VoiceOver descriptions for invitation review, identity checks, group changes and interrupted delivery. Never show message contents in lock-screen notifications by default.

- **Direct.** Show “Alice and Bob · 3 devices” when appropriate. Expand to inspect each endpoint and current grant. Require a chat grant on this device, direct comparisons and a bound single-use invitation. The verified roster always controls the composer.
- **Add device.** Follow [admission](groups.md#adding-another-device). Show the new device and require approval of the new audience. Do not turn a two-person chat into a group for a new phone. No automatic history transfer. A known withdrawal pauses sends before the fresh-path removal, even if the administrator is offline.
- **Add a person.** Offer “Turn this chat into a group” and “Start a separate group.” Explain who will see future messages and which history stays private. For [in-place expansion](groups.md#expanding-a-direct-chat), show all three people and which founder proposes and which commits. Pause sends during the proposal. If refused, resume only after the original audience is confirmed in a successor epoch.
- **New group.** Show the [proposed roster and administrators](groups.md#starting-a-separate-group) before sending separate invitations. Show who still needs to respond and which invitation expired. Keep private chats available. Never silently form a smaller group or reuse earlier approvals for a new audience.
- **At the boundary.** On the verified expansion commit, move the thread into groups, clear the direct shortcut, invalidate old confirmation handles and show a permanent membership marker in the timeline. Retain only locally available prior history above it. The new participant sees an empty earlier timeline. Suppress quotes, search previews, reply references and attachment links crossing this boundary. Reconfirm unsent text explicitly. A separate group starts empty and leaves the original direct chat available.
- **Groups.** Show authenticated joins, departures, removals, device changes and which current members are administrators. Explain that ordinary admission and expulsion of people require any current administrator. Any eligible member can carry out a proven device withdrawal. Show how an existing member can admit an authorized sibling device. Distinguish personally compared contacts from group-only IDs. Require explicit roster review before sending to unfamiliar members. A two-member group still displays “Group” with the current member list. Starting a private message with a former participant must open or create a distinct direct conversation. Never infer privacy from count alone.
- **State.** Rust owns MLS state, credential checks, protected storage, the [peer outbox and local commit journal](groups.md#ordering-and-offline-delivery). Swift receives opaque thread handles, typed events and requested display text. Bind each send confirmation to the group ID, kind, epoch, confirmed transcript hash and roster. Persist exact ciphertext for retry. Erase the plaintext timeline on lock unless the user has explicitly enabled a separately reviewed local retention policy. Warn that saved history remains exposed to later local access. Never sync or back up MLS secrets or message keys. Use the latest accepted local contact information. Show “Checking group changes” while [processing competing Commits](groups.md#choosing-one-successor). Show only the accepted membership change in the timeline. For an omitted change, show what still needs action. Never claim that every peer has applied a local decision.
- **Reconnect.** Show “Catching up” for missing handshakes and “Repairing group” during [same-group recovery](reconnect.md). Rust compares available evidence and repairs eligible leaves over a verified independent route. A continuously enrolled device can certify its own fresh leaf under the existing approval. Pause for local authorization when its provider requires it. Never ask the owner to sign MLS credentials. Pause affected sends, invitations and files. Keep the sidebar entry, group ID and local history. Show a boundary and any access changes. Never combine message histories across branches. Explain which removals were carried forward, which invitations need review and why an earlier delivery cannot be undone.
- **When recovery needs help.** Show the missing peer, evidence or approval. Offer an independent comparison of the group ID, epoch and epoch authenticator. Avoid automatic trust changes or replacement conversations. Keep the pending work separate from new sends. A stalled group must not block other conversations or independent archives.

**Pass condition.** Follow the [two-person, three-device example](groups.md#from-one-key-to-a-group). Withdraw the Mac while Bob is offline. Ensure both affected chats stop until rekeyed. Keep the same identity, phone, conversation IDs and unaffected grants. Reject an expansion where the second approval comes from Alice's other device. Remove a whole person with two devices. Replaying an old Welcome cannot bring either back.

Start a separate group with Alice, Bob and Carol. Decline one invitation and confirm no group message is released. Change the roster and reject an old acceptance. Complete a fresh attempt and check both private chats still use their original IDs and separate keys.

Expand a two-person chat with an offline draft pending. Alice and Bob see the same membership marker. Carol sees no earlier messages, and the old draft stays unsent. Repeat with a declined invitation. Send several messages to an offline peer after acceptance without consuming any further KeyPackages. Exchange the queued ciphertexts and handle duplicates and reordering. With Alice and Bob as administrators, put Alice offline and have Bob remove Carol while Dan is composing. Confirm that Alice catches up later, Dan's draft requires new approval and Carol cannot decrypt the new epoch. Have Alice and Bob independently remove different members while disconnected. Reconnect them over a verified direct chat. Verify both removals, one unchanged thread and group ID, fresh keys on the returning device and no automatic resend. Repeat with a conflicting Add. Confirm that a discarded invitation grants no membership on the continuing history. Test missing sponsors and interrupted recovery.

## Release sequence

1. Rehearse [profile replacement](transitions.md#required-rehearsal-before-release), isolated recovery and the [shared fixtures](conformance/README.md). Include a clean first launch with all networking denied.
2. Ship an internal build for direct contact exchange, rotation, restore, lock and file interoperability. Require keyboard and VoiceOver access to full IDs, checkpoints, errors and confirmations. Sign and notarize the macOS distribution and test an upgrade and interrupted restore.
3. Exercise invitation and file exchange via both a peer transport and user-selected files. Test missing recipients, duplicate imports, conflicting histories, full queues, one or all administrators offline and membership changes during a send. Measure per-device bandwidth and storage at the proposed group sizes.
4. Gate chat on independent MLS interoperability for direct chats, expansion and groups, rollback protection, crash recovery and key erasure. Verify that every required workflow has a path without a hosted dependency.
