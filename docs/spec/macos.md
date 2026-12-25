# Keys for macOS

**Draft product specification.** Build a new Rust core and a native Swift frontend. The first end-to-end task is to find a key by account, understand the evidence for it, and encrypt a file the recipient can open in the new app. A recipient who enabled [Queued delivery](queued.md) can be offline during encryption and open the file once after reconnecting. Live requires both endpoints online. Archive creates a reopenable file. The [protocol](history.md) stands on its own.

## Released baseline and proposed scope

The reference is the [v0.2.4 macOS release](https://github.com/keys-pub/app/releases/tag/v0.2.4), commit `2748c07`. This inventory uses source and published documentation. It does not assume the old network services still work. The [app package](https://github.com/keys-pub/app/blob/v0.2.4/package.json) bundles Electron and `keysd`. The [local RPC session](https://keys.pub/docs/specs/auth.html) uses an in-memory token until lock or service exit. The [main navigation](https://github.com/keys-pub/app/blob/v0.2.4/src/renderer/nav.tsx) has four destinations and a lock action.

| Area and reference | Released behavior | Proposed first release |
| --- | --- | --- |
| [Keys](https://github.com/keys-pub/app/tree/v0.2.4/src/renderer/key) | Generate EdX25519 or X25519, label, search, import, export and remove. Link an account and inspect history. | Enroll three independent administrators, a working signer and an archive key. Show the permanent identity ID and key history. |
| [Identity](https://github.com/keys-pub/app/blob/v0.2.4/src/renderer/user/sign.tsx) | GitHub, Twitter, Reddit and HTTPS posting flows. | Start with GitHub Gists and HTTPS. Other providers require reviewed publication and ownership rules. |
| [Crypto](https://github.com/keys-pub/app/tree/v0.2.4/src/renderer/encrypt) | Text and files, multiple recipients, sender selection, include self and sign options, decrypt, sign and verify. | Retain the workflows with [new message formats](messages.md). Offer Queued, Live, Archive and standalone signatures. |
| [Secrets](https://github.com/keys-pub/app/blob/v0.2.4/src/renderer/secrets/edit.tsx) | Passwords, generator, notes, search, edit and removal. | Local encrypted passwords and notes. No secret contents in discovery requests, public statements or diagnostics. |
| [Settings](https://github.com/keys-pub/app/blob/v0.2.4/src/renderer/settings/index.tsx) | General, Vault, Auth, FIDO2 and Debug. [Provisions](https://github.com/keys-pub/app/blob/v0.2.4/src/renderer/auth/provisions.tsx) include password, paper key and FIDO2. [Vault](https://github.com/keys-pub/app/blob/v0.2.4/src/renderer/vault/index.tsx) has opt-in sync and device enrollment. | Local unlock, lock policy, recovery and backup status. Defer cloud sync, hardware provisioning and authenticator management. Omit raw database browsing. |
| [Experimental routes](https://github.com/keys-pub/app/blob/v0.2.4/src/renderer/routes.tsx) | Wormhole is experimental. Channels is commented out. | Neither is a release dependency. Omit both. |

The new app has a separate identity, data container and network namespace. No key, message, vault, chain, trust record or service from the previous product is accepted. Never open or modify the old app’s data.

## Architecture and trust boundaries

- **Rust** owns all application logic, key material, key rotation, vault state, restore, network policy, proof checking, chain replay, signing and encryption. Implement the app afresh using established cryptographic libraries. The old Go code is background material only. No runtime Go daemon, Electron renderer or localhost control port.
- **Swift** owns native windows, menus, sheets, keyboard commands, file panels, VoiceOver labels, progress and OS authentication prompts. Use a narrow in-process binding. Swift receives typed view models, opaque session and operation handles, and explicitly requested plaintext for display. Never pass raw private keys to Swift for cryptographic operations. Treat user-entered secrets as transient and suppress restoration of sensitive views.
- **Platform integration** uses [Keychain Services](https://developer.apple.com/documentation/security/keychain-services) for device-local protection with user-presence policy. Keep encrypted application data in an isolated app container. Expose only the platform operations needed to Rust. In-process boundaries improve ownership and testability. They do not isolate a compromised process.
- **Untrusted sources** include the directory, proof locations, imported files, search strings and local cache contents. Treat a locked Mac, a lost backup, a stale index, malicious records and interrupted writes as design cases. An actively compromised OS, stolen unlocked session or an attacker controlling both signing key and service account exceeds these guarantees.

### Interface contract

Rust provides asynchronous operations to unlock and lock, list public summaries, import and export, prepare and confirm a claim or revocation, refresh evidence, prepare recipients, process a text buffer or file stream, and manage secrets. Each operation returns an ID, typed progress and a terminal result. Provide cancellation. Translate stable error categories in Swift. Do not propagate raw service responses into error dialogs.

A preparation handle binds the exact key IDs, operation, input, selected mode, evidence snapshot, destination and session generation. Reconfirm after any change. Confirm once. Reject stale handles even if Swift reuses a view. Pass opened file handles where feasible, stage output privately and check input stability. Separate public metadata from sensitive outputs in memory and logs. Version the binding, encrypted store and export format independently of the public wire protocol.

## User journeys and acceptance criteria

### Set up, lock and recover

1. Start locked. Offer new local storage or restoration of a new-format backup. Explain which device and recovery material can restore access. Require a tested recovery path before treating a backup as complete.
2. Generate vault secrets with the OS random source. Use authenticated encryption for private records and bind record identity, type and schema to authentication. Keep key wrapping distinct from record encryption. No plaintext index of secrets. Reject unknown storage versions and authentication failures without overwriting data.
3. Lock on command, screen lock, sleep, quit and configurable inactivity. Invalidate handles first. Cancel outstanding work, discard staged plaintext, clear sensitive views and release key material. Clear only an unchanged app-owned clipboard item after the selected timeout. Do not promise erasure of copies taken by other apps.
4. Require fresh authorization for private export, recovery changes and destructive actions. A lost password cannot be reset by a directory operator. Show the consequences before any local reset. Explain that the recovery secret and encrypted backup must be stored separately. Keep administrative keys out of the working vault. Exclude Queued private prekeys, their wrapping secrets, Live delivery keys and transient plaintext from all backups, restoration, analytics and crash reports.
5. Before release, specify and review the exact vault and portable backup formats, password derivation parameters, Keychain access controls, restore tests and failure recovery. Disable unsupported import and export variants until covered. The sigchain format is unsuitable for secret storage.

**Pass condition.** Lock during decryption and unlock again. The old operation cannot deliver a result. A failed restore leaves the old store accessible and reports the specific missing credential or unsupported format without logging secrets.

### Manage identities and rotate keys

- Present the full copyable identity ID, local label, current administrative set, content signing key, archive key, backup status, observed head, witness count and history timeline. Mark the public-key fingerprint as distinct from the permanent ID. A local label confers no authority.
- On enrollment, guide the owner through three independent ML-DSA-65 administrator keys. One example uses the Mac, a second trusted device and an isolated recovery signer. Require each device to verify the initial public descriptor, test its own key and show the same permanent ID. Require two devices to review and sign the exact creation prefix. Keep signing secrets on their own devices. If independence cannot be established, do not claim one-device compromise resilience or quietly switch to a single root.
- The Rust core prepares, validates and exports the exact unsigned prefix to the second signer, which independently checks history and displays the intended effects before approval. Only public keys, prefixes and signatures travel between signers. For a removable-file exchange use the exact prefix and a separate raw 3,309-byte signature per selected slot. Reject altered, stale or duplicate approvals. Never execute or trust unsigned signing requests. An offline signer needs the independently verified public history before approval. Require fresh local authentication for each administrative signature.
- Generate independent ML-DSA-65 content and X-Wing archive keys. Check private-to-public correspondence and test a local encryption round trip. No network request is needed for local creation. To exchange a local contact, export the initial 5,856-byte descriptor followed by 1–1,024 ordered frames, each preceded by a two-byte big-endian frame length. Enforce a 16,384-byte frame bound and a 16,785,120-byte bundle bound. Require complete replay from creation, exact EOF and independent full-ID comparison. Never replace a saved head with a shorter or conflicting history. Show “Local copy · freshness unknown.” Permit explicit Archive delivery to these contacts only after comparison.
- To go public, preview the complete history and permanent disclosures. Require confirmation and publish to [witness mirrors](witnesses.md). Save public status durably. A directory outage may delay search indexing. Show publication, indexing and provider verification separately. Never demote a public contact to local-only when a check fails.
- For ordinary working-key rotation, verify the fresh pair locally and obtain two administrator approvals. Journal the pending frame and replacement keys before release. Freeze new use until confirmation, then stop using old signing keys, offer archive-key retention with a warning and require updated backup verification. Cancel outstanding Live offers. Warn before rotation that unopened Queued deliveries to the old epoch will be lost, then destroy all old prekeys.
- On a lost or exposed administrator, provide a [recovery flow](history.md#loss-or-theft) for the two unaffected signers. Replace all five long-lived keys and require a new account post. If two administrators might be compromised, quarantine the old identity, issue a new one and compare IDs independently. Never accept an old signature alone as proof of continuity.
- Distinguish local deletion, withdrawal of a claim, key replacement and permanent retirement. Show which historical archives would become unreadable before deleting the last decryption secret. Preserve checkpoints. Restoring a backup must not revive old administrator authority, private prekeys, pending offers or stale signing keys.

**Pass condition.** With one administrator offline, complete a replacement using the remaining two. The ID is unchanged, the old authority cannot append, the old account proof is inactive and only explicitly retained archive secrets open previous archives. Working keys and a single administrator cannot force the change.

### Find, verify and publish an identity

Search locally as the user types. Send an exact lookup only on explicit request. Explain that lookup and proof checks reveal the queried identity to remote services. Present the ID before pinning. A changed identity ID always requires a new explicit decision and comparison over an independent channel.

| Evidence | What the UI should say | Allowed behavior |
| --- | --- | --- |
| Signature alone | “Signed by” and the signing public key | Inspect content without asserting account control |
| Five of seven fresh receipts and current matching post | “Proof checked” with service, check time and observed head | Confirm and pin the selected ID. Recheck before a new name-based send. |
| Offline, unavailable or incomplete | “Last checked” with time if known, and reason | Block name resolution. Allow historical inspection. Allow local-only archives and queue public intent without encrypting. |
| Missing or changed proof, revoked claim | Show the precise failed check or revoke sequence | Remove name-based eligibility. Preserve historical attribution by key. |
| Changed pin, rollback or fork | Show old and proposed IDs or heads side by side | Block automatic use and signing on conflicting history. Preserve both observations. |
| Retired | Show terminal sequence | Historical verification and decryption only |

Follow the [publication and verification steps](history.md#4-account-control). Review the name, destination, public history and permanence before signing. Show the number of distinct fresh witnesses and the last observed head. A disappeared post never silently frees an on-chain claim. Recovery keeps the ID but clears all account evidence.

**Pass condition.** With the example chain pinned at position 3, returning position 2 cannot restore the HTTPS identity. At position 4 a Gist with a different owner cannot enable name-based sending. At 5 recovery clears the claim. At 6 ordinary rotation cannot restore it. At 7 retirement is terminal.

### Encrypt, decrypt, sign and verify

- Use [Keys Protocol 1 messages](messages.md) for armored text and binary files. Use binary files for Queued transfers. Reject foreign formats and unknown versions. Hash and sign the unmodified bytes.
- Default to **Queued** for public identities. Describe the option as “Send now, open once.” Show eligibility and the earliest opening deadline across recipients before export. Require confirmation before consuming inventory. If anyone lacks an eligible prekey, explain which recipient blocked sending. Never silently switch to Archive. The encrypted file may travel by attachment or another channel. Export means “Ready to send.” It does not imply delivery or remote erasure.
- On the receiving Mac, make offline receipt opt-in. Explain the single-device limit, exposure before erasure and loss of unopened files on device loss, expiry or rotation. Show the estimated pool count, earliest expiry, refill status and last refresh. Rust manages generation, durable allocation records, exclusive opening, cleanup and replenishment while unlocked. Only protected, unused prekeys and public metadata may survive a lock. A restored vault must never restore the ability to use a spent key.
- Open a Queued file on the issuing Mac after unlock. Explain the need to check both identities online and prompt before network access. Show the verified sender and the one-time nature of opening before final acceptance. If the user cancels before consumption, clear staged data and preserve the pending key. If interrupted after consumption, explain the possible loss. Warn that saving plaintext keeps a separate readable copy.
- Offer **Live** when all parties are online and prefer memory-only keys. Require an authorized sender, online consent and a fresh signed one-use offer from every recipient. Display the resolved IDs and offer progress. On expiry, recipient absence or lost quorum show why delivery is blocked. Keep only user intent for a retry. Never silently change to Archive or add a persistent sender copy. Pause public actions that lack five matching witnesses, while retaining local archive access.
- Offer **Archive** as a separate action. Explain that a stolen archive key can open saved copies later. Default to signing, show the recipient list, reject duplicates and let the user explicitly include the sender. Only Archive can omit a sender signature. Never label unsigned content as sender-authenticated. Offer binary files or bounded armor for Archive and standalone signatures. Live has no reusable encrypted export.
- Clear pending offers on lock, crash, timeout, cancellation or key change. Never persist live secrets, even in backups or recoverable temporary files. Explicitly distinguish saving the delivered plaintext from preserving an encrypted archive. Do not promise that a remote device erased its copy.
- Sign with the selected identity’s active content key. Support attached and detached signatures. For detached verification select the original bytes separately. Preserve input bytes, including newline style. Show signer ID independently from any live identity evidence.
- Show progress and cancellation for large files. Validate final authentication and end-of-stream before presenting success, releasing plaintext or atomically publishing output. Never overwrite the source. Require a destination choice for collisions and ignore untrusted embedded paths. Use plain text display without executing or fetching embedded content.

**Pass condition.** Round-trip text and files between independent implementations in both directions. Send a Queued file with the receiving Mac shut down. Reconnect it with the sender offline and open once. Repeat after a stockout, a restart, a rotation and an attempted backup restore. Include duplicate offer use, a stolen archive key after Live delivery, timeout, multiple recipients, unsigned archives, missing private key, altered final block, wrong detached file, cancellation, a full disk and destination collisions. Failures leave no published partial output.

### Secrets and settings

Create, edit, filter and delete passwords and notes while unlocked. Generate passwords using the system random source with unbiased character selection. Mask secrets by default, require explicit reveal or copy and hide them on lock. Settings expose lock interval, clipboard timeout, backup verification date, storage version and redacted diagnostics. No background sync, secret telemetry or automatic public lookup. Verify that a known test secret never appears in logs, crash metadata, restored windows or public search.

## Release sequence

1. Validate the byte format and trust states with [shared fixtures](conformance/vectors.json), a mock directory, a prekey allocator, seven independent test witnesses and mock proof hosts. Test offline and hostile responses before enabling public writes.
2. Ship an internal local-only build for rotation, restore, lock and file interoperability. Require keyboard and VoiceOver access to full IDs, errors and confirmations. Sign and notarize the macOS distribution and test an upgrade and interrupted restore.
3. Exercise direct witness reads with the directory down and two operators offline. Repeat with three unavailable and verify that no new public send proceeds. Enable publication only after review of writer recovery, checkpoint durability, provider behavior and the public API. Separately evaluate sync, hardware tokens, additional providers and additional signer transports.
