# Keys for macOS

**Draft product specification.** Build a new Rust core and a native Swift frontend. The first end-to-end task is to find a key by account, understand the evidence for it, and encrypt a file the recipient can open in the new app. A full root ID identifies a contact. To encrypt offline, the sender also needs a verified public history containing the recipient key. The [protocol](history.md) stands on its own.

## Released baseline and proposed scope

The reference is the [v0.2.4 macOS release](https://github.com/keys-pub/app/releases/tag/v0.2.4), commit `2748c07`. This inventory uses source and published documentation. It does not assume the old network services still work. The [app package](https://github.com/keys-pub/app/blob/v0.2.4/package.json) bundles Electron and `keysd`. The [local RPC session](https://keys.pub/docs/specs/auth.html) uses an in-memory token until lock or service exit. The [main navigation](https://github.com/keys-pub/app/blob/v0.2.4/src/renderer/nav.tsx) has four destinations and a lock action.

| Area and reference | Released behavior | Proposed first release |
| --- | --- | --- |
| [Keys](https://github.com/keys-pub/app/tree/v0.2.4/src/renderer/key) | Generate EdX25519 or X25519, label, search, import, export and remove. Link an account and inspect history. | Create an identity with three independent keys. Show root, working keys, historical epochs and evidence. Rotate the working keys together. |
| [Identity](https://github.com/keys-pub/app/blob/v0.2.4/src/renderer/user/sign.tsx) | GitHub, Twitter, Reddit and HTTPS posting flows. | Start with GitHub Gists and HTTPS. Other providers require reviewed publication and ownership rules. |
| [Crypto](https://github.com/keys-pub/app/tree/v0.2.4/src/renderer/encrypt) | Text and files, multiple recipients, sender selection, include self and sign options, decrypt, sign and verify. | Retain the workflows with [new message formats](messages.md). Distinguish unsigned encryption, signed encryption and public signatures. |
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
4. Require fresh authorization for private export, recovery changes and destructive actions. A lost password cannot be reset by a directory operator. Show the consequences before any local reset. Explain that the recovery secret and encrypted backup must be stored separately.
5. Before release, specify and review the exact vault and portable backup formats, password derivation parameters, Keychain access controls, restore tests and failure recovery. Disable unsupported import and export variants until covered. The sigchain format is unsuitable for secret storage.

**Pass condition.** Lock during decryption and unlock again. The old operation cannot deliver a result. A failed restore leaves the old store accessible and reports the specific missing credential or unsupported format without logging secrets.

### Manage identities and rotate keys

- Show local identities, pinned contacts and explicit remote search. Present the full copyable root ID, local label, active signing and encryption keys, backup status, observed head, witnesses and history timeline. A local label confers no authority.
- Create a local identity by generating independent keys and signing the create frame. Keep the root separately protected and require fresh user presence for all root operations. Verify the private-to-public correspondence of every key and round-trip a private test message before use. No network request occurs on creation.
- To exchange a local contact, export the full public history as ordered frames, each preceded by a two-byte big-endian frame length. Limit a bundle to 1,024 frames and 526,336 bytes. Require a complete replay starting at creation, no trailing bytes and independent full-ID comparison. Never replace a saved head with an older or conflicting bundle. The transport lengths carry no authority. Display “Local copy · freshness unknown.” A bare root ID cannot receive encrypted files.
- To go public, preview all history including superseded claims. Obtain confirmation and publish through the [directory and witnesses](history.md#5-proposed-directory-contract). Record public status persistently. Do not downgrade a public contact to local-only after a failed refresh.
- For routine rotation or suspected working-key exposure, generate a fresh pair, verify both locally and authorize the replacement with the root. Store replacement secrets and the pending frame durably before release. Block new use during the transition. On confirmation stop using the old signing secret, offer to retain old decryption secrets with an exposure warning and require an updated backup. Preserve old public epochs. An untrusted old key cannot authorize a replacement.
- Treat removal from this Mac, withdrawal of an account claim and permanent retirement as separate actions. Explain loss of decryption and administrative authority before deleting the last private copy. Preserve anti-rollback checkpoints. Root loss without recovery requires a new identity. Suspected root compromise requires out-of-band notification and independent repinning. An old root cannot reliably vouch for its own replacement after compromise.

**Pass condition.** Rotate an identity. Its root pin stays unchanged. An old backup cannot roll back a more recent contact head. A file to the previous epoch opens only with the old recipient secret. Its signature identifies the historical signing key without implying it remains authorized.

### Find, verify and publish an identity

Search locally as the user types. Send an exact lookup only on explicit request. Explain that lookup and proof checks reveal the queried identity to remote services. Present the ID before pinning. A changed root always requires a new explicit decision and comparison over an independent channel.

| Evidence | What the UI should say | Allowed behavior |
| --- | --- | --- |
| Signature alone | “Signed by” and the signing public key | Inspect content without asserting account control |
| Valid witnessed history and current matching post | “Proof checked” with service, check time and observed head | Confirm and pin the selected ID. Recheck before a new name-based send. |
| Offline, unavailable or incomplete | “Last checked” with time if known, and reason | Block name resolution. Allow historical inspection. Only explicitly local contacts permit offline sends. |
| Missing or changed proof, revoked claim | Show the precise failed check or revoke sequence | Remove name-based eligibility. Preserve historical attribution by key. |
| Changed pin, rollback or fork | Show old and proposed IDs or heads side by side | Block automatic use and signing on conflicting history. Preserve both observations. |
| Retired | Show terminal sequence | Historical verification and decryption only |

Follow the [publication and verification steps](history.md#4-account-control). Review the name, destination, public history and permanence before signing. Show progress separately for directory append, proof posting and independent recheck. A disappeared post never silently frees an on-chain claim. When replacing a lost root, create a new identity and repeat verification. Possession of a new key gives no authority over the old one.

**Pass condition.** With the example chain pinned at position 3, returning position 2 cannot restore the HTTPS identity. At position 4 a Gist with a different owner cannot enable name-based sending. At 5 the same proof applies to the new epoch. At 6 no proof restores eligibility.

### Encrypt, decrypt, sign and verify

- Use [Keys Protocol 1 messages](messages.md) for armored text and binary files. Reject foreign formats and unknown versions. Hash and sign the unmodified bytes.
- For encryption, display all resolved IDs, remove duplicates by encryption key, and require at least one recipient. Offer signed encryption by default for a selected sender. Make unsigned encryption explicit. Including the sender adds a recipient and must be visible. Show no sender identity for an unsigned envelope.
- Sign with the selected identity’s active content key. Support attached and detached signatures. For detached verification select the original bytes separately. Preserve input bytes, including newline style. Show signer ID independently from any live identity evidence.
- Show progress and cancellation for large files. Validate final authentication and end-of-stream before presenting success, releasing plaintext or atomically publishing output. Never overwrite the source. Require a destination choice for collisions and ignore untrusted embedded paths. Use plain text display without executing or fetching embedded content.

**Pass condition.** Round-trip text and files between independent implementations in both directions. Include multiple recipients, unsigned encryption, missing private key, altered final block, wrong detached file, cancellation, a full disk and destination collisions. Failures leave no published partial output.

### Secrets and settings

Create, edit, filter and delete passwords and notes while unlocked. Generate passwords using the system random source with unbiased character selection. Mask secrets by default, require explicit reveal or copy and hide them on lock. Settings expose lock interval, clipboard timeout, backup verification date, storage version and redacted diagnostics. No background sync, secret telemetry or automatic public lookup. Verify that a known test secret never appears in logs, crash metadata, restored windows or public search.

## Release sequence

1. Validate the byte format and trust states with [shared fixtures](conformance/vectors.json), a mock directory and mock proof hosts. Test offline and hostile responses before enabling public writes.
2. Ship an internal local-only build for rotation, restore, lock and file interoperability. Require keyboard and VoiceOver access to full IDs, errors and confirmations. Sign and notarize the macOS distribution and test an upgrade and interrupted restore.
3. Enable public reads against the new test service. Enable publication only after review of writer recovery, checkpoint durability, provider behavior and the public API. Separately evaluate sync, hardware tokens, additional providers and multi-device signing.
