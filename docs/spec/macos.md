# Keys for macOS

**Draft product specification.** Build a new Rust core and a native Swift frontend. The first end-to-end task is to find a key by account, understand the evidence for it, and encrypt a file the recipient can open using existing Keys software. A user with a full key ID must also be able to work offline. The [protocol](sigchain-v2.md) stands on its own.

## Released baseline and proposed scope

The reference is the [v0.2.4 macOS release](https://github.com/keys-pub/app/releases/tag/v0.2.4), commit `2748c07`. This inventory uses source and published documentation. It does not assume the old network services still work. The [app package](https://github.com/keys-pub/app/blob/v0.2.4/package.json) bundles Electron and `keysd`. The [local RPC session](https://keys.pub/docs/specs/auth.html) uses an in-memory token until lock or service exit. The [main navigation](https://github.com/keys-pub/app/blob/v0.2.4/src/renderer/nav.tsx) has four destinations and a lock action.

| Area and reference | Released behavior | Proposed first release |
| --- | --- | --- |
| [Keys](https://github.com/keys-pub/app/tree/v0.2.4/src/renderer/key) | Generate EdX25519 or X25519, label, search, import, export and remove. Link an account and inspect history. | Retain both key types and local workflows. Add explicit full-ID comparison, chain state and evidence details. Default to encrypted private exports. |
| [Identity](https://github.com/keys-pub/app/blob/v0.2.4/src/renderer/user/sign.tsx) | GitHub, Twitter, Reddit and HTTPS posting flows. | Read legacy history separately. Start v2 publication with GitHub Gists and HTTPS. Show other providers as legacy until their ownership checks and posting limits have reviewed profiles. |
| [Crypto](https://github.com/keys-pub/app/tree/v0.2.4/src/renderer/encrypt) | Text and files, multiple recipients, sender selection, include self and sign options, decrypt, sign and verify. | Retain these actions and existing Saltpack formats. Explicitly distinguish sender authentication, signed content and anonymous encryption. |
| [Secrets](https://github.com/keys-pub/app/blob/v0.2.4/src/renderer/secrets/edit.tsx) | Passwords, generator, notes, search, edit and removal. | Local encrypted passwords and notes. No secret contents in discovery requests, public statements or diagnostics. |
| [Settings](https://github.com/keys-pub/app/blob/v0.2.4/src/renderer/settings/index.tsx) | General, Vault, Auth, FIDO2 and Debug. [Provisions](https://github.com/keys-pub/app/blob/v0.2.4/src/renderer/auth/provisions.tsx) include password, paper key and FIDO2. [Vault](https://github.com/keys-pub/app/blob/v0.2.4/src/renderer/vault/index.tsx) has opt-in sync and device enrollment. | Local unlock, lock policy, recovery and backup status. Defer legacy cloud sync, hardware provisioning and authenticator management to separate compatibility work. Omit raw database browsing. |
| [Experimental routes](https://github.com/keys-pub/app/blob/v0.2.4/src/renderer/routes.tsx) | Wormhole is experimental. Channels is commented out. | Neither is a release dependency. No changes to the [Noise channel protocol](https://keys.pub/docs/specs/wormhole.html). |

The scope choices above are proposed staging decisions. The prior app must remain usable for unsupported data and devices. A new app must never strand a user by replacing an installation or changing a vault it cannot fully migrate.

## Architecture and trust boundaries

- **Rust** owns all application logic, key material, key conversions, vault state, migrations, network policy, proof checking, chain replay, signing and Saltpack operations. Implement the app afresh using established cryptographic libraries. The Go code supplies compatibility examples and test oracles only. No runtime Go daemon, Electron renderer or localhost control port.
- **Swift** owns native windows, menus, sheets, keyboard commands, file panels, VoiceOver labels, progress and OS authentication prompts. Use a narrow in-process binding. Swift receives typed view models, opaque session and operation handles, and explicitly requested plaintext for display. Never pass raw private keys to Swift for cryptographic operations. Treat user-entered secrets as transient and suppress restoration of sensitive views.
- **Platform integration** uses [Keychain Services](https://developer.apple.com/documentation/security/keychain-services) for device-local protection with user-presence policy. Keep encrypted application data in an isolated app container. Expose only the platform operations needed to Rust. In-process boundaries improve ownership and testability. They do not isolate a compromised process.
- **Untrusted sources** include the directory, proof locations, imported files, search strings and local cache contents. Treat a locked Mac, a lost backup, a stale index, malicious records and interrupted writes as design cases. An actively compromised OS, stolen unlocked session or an attacker controlling both signing key and service account exceeds these guarantees.

### Interface contract

Rust provides asynchronous operations to unlock and lock, list public summaries, import and export, prepare and confirm a claim or revocation, refresh evidence, prepare recipients, process a text buffer or file stream, and manage secrets. Each operation returns an ID, typed progress and a terminal result. Provide cancellation. Translate stable error categories in Swift. Do not propagate raw service responses into error dialogs.

A preparation handle binds the exact key IDs, operation, input, selected mode, evidence snapshot, destination and session generation. Reconfirm after any change. Confirm once. Reject stale handles even if Swift reuses a view. Pass opened file handles where feasible, stage output privately and check input stability. Separate public metadata from sensitive outputs in memory and logs. Version the binding, encrypted store and export format independently of the public wire protocol.

## User journeys and acceptance criteria

### Set up, lock and recover

1. Start locked. Offer new local storage or an explicit import. Explain which device and recovery material can restore access. Require a tested recovery path before treating a backup as complete.
2. Generate vault secrets with the OS random source. Use authenticated encryption for private records and bind record identity, type and schema to authentication. Keep key wrapping distinct from record encryption. No plaintext index of secrets. Reject unknown storage versions and authentication failures without overwriting data.
3. Lock on command, screen lock, sleep, quit and configurable inactivity. Invalidate handles first. Cancel outstanding work, discard staged plaintext, clear sensitive views and release key material. Clear only an unchanged app-owned clipboard item after the selected timeout. Do not promise erasure of copies taken by other apps.
4. Require fresh authorization for private export, recovery changes and destructive actions. A lost password cannot be reset by a directory operator. Show the consequences before any local reset. A paper recovery credential, a key seed and an encrypted vault backup are different objects.
5. Before release, specify and review the exact vault and portable backup formats, password derivation parameters, Keychain access controls, restore tests and failure recovery. Disable unsupported import and export variants until covered. The sigchain format is unsuitable for secret storage.

**Pass condition.** Lock during decryption and unlock again. The old operation cannot deliver a result. A failed restore leaves the old store accessible and reports the specific missing credential or unsupported format without logging secrets.

### Manage keys and migrate

- Show a split view with local keys and explicit remote search. Each detail view presents full copyable ID, local label, key type, private material availability, backup state, pin, and a timeline of verified statements. Local labels confer no identity assurance.
- Create `kex` by default. Offer `kbx` for encryption only. Disable signing, claims and revocation for `kbx` and public-only records. A newly generated key remains private to this device until explicit export or publication. Match [legacy EdX25519 conversion](../../edx25519.go) and [ID encoding](../../id.go) using compatibility vectors. Fail a conversion error. Never reinterpret signing bytes as an X25519 key.
- Import public IDs and supported encrypted exports into a staging area. Recompute IDs from private material and reject mismatches. Show duplicates, type, provenance, skipped items and any change to a pinned name. A duplicate public import cannot replace a private key. Save only the reviewed selection atomically.
- Migrate using user-selected exports, preserving original files and the old app's storage. Never read the old daemon's token, adopt an old trust badge, or publish on import. Compare IDs, verify a historical signature, decrypt a known file and test restore before advising removal of old data. Keep unsupported vault entries and hardware-bound credentials in the legacy app.
- Distinguish removing a local key, revoking an identity, and retiring a key publicly. Before deleting the last private copy, explain loss of decryption and the ability to revoke. Local removal must leave public history and anti-rollback checkpoints intact.

**Pass condition.** Import a public key twice, then its secret, then a mismatched export. One usable private entry remains. Existing messages decrypt. No request was sent to a directory.

#### Legacy export compatibility

The Rust importer must recognize the following [Go export formats](../../api/encode.go) in an explicit legacy import flow. Cap the input at 1 MiB per key, decode one armored message and reject trailing objects. The brand selects the expected plaintext schema. It is outside the encrypted record, so validate the contents independently.

| Armor brand | Authenticated plaintext |
| --- | --- |
| `KEY` | One [MessagePack key record](../../api/key.go). Check type, ID, public bytes and any private material for consistency. Keep labels and notes local. Reject duplicate fields and unsupported key types. Never restore a deleted entry silently. |
| `EDX25519 KEY` | Exactly 64 bytes. Derive the Ed25519 public key from the first 32 seed bytes and compare with the final 32 before use. |
| `X25519 KEY` | Exactly 32 private bytes. Derive the encryption-only public key and display the resulting `kbx` ID for confirmation. |

For these legacy inputs only, follow [the password envelope](../../secretbox.go). The binary input is a 16-byte salt, a 24-byte nonce and the NaCl secretbox output including its 16-byte authenticator. Use the original UTF-8 password bytes with Argon2id, one pass, 65,536 KiB, four lanes and 32 output bytes. Authenticate before parsing plaintext. The old [export dialog](https://github.com/keys-pub/app/blob/v0.2.4/src/renderer/export/index.tsx) allowed an empty password. Require an explicit choice to import that case and treat it as unprotected. Never retry with an empty password after failure.

Use [`TestDecodeOld`](../../api/encode_test.go) as a fixed compatibility case. The imported ID must match the fixture exactly. A wrong password or changed ciphertext must leave the key list and all existing pins unchanged.

### Find, verify and publish an identity

Search locally as the user types. Send an exact lookup only on explicit request. Explain that lookup and proof checks reveal the queried identity to remote services. Present the ID before pinning. A changed key always requires a new explicit decision and comparison over an independent channel.

| Evidence | What the UI should say | Allowed behavior |
| --- | --- | --- |
| Signature alone | “Signed by” and full ID | Inspect content without asserting account control |
| Valid chain and current matching post | “Proof checked” with service, check time and observed head | Confirm and pin the selected ID. Recheck before a new name-based send. |
| Offline, unavailable or incomplete | “Last checked” with time if known, and reason | Block name resolution. Allow deliberate offline selection by an independently known full ID, subject to known retirement and conflict blocks. |
| Missing or changed proof, revoked claim | Show the precise failed check or revoke sequence | Remove name-based eligibility. Preserve historical attribution by key. |
| Changed pin, rollback or fork | Show old and proposed IDs or heads side by side | Block automatic use and signing on conflicting history. Preserve both observations. |
| Retired | Show terminal sequence | Historical verification and decryption only |

Follow the [publication and verification steps](sigchain-v2.md#4-account-control). Review the name, destination, public history and permanence before signing. Show progress separately for directory append, proof posting and independent recheck. A disappeared post never silently frees an on-chain claim. When replacing a lost key, create a new identity and repeat verification. Possession of a new key gives no authority over the old one.

**Pass condition.** With the example chain pinned at position 2, a server returning only position 1 cannot restore the HTTPS identity. At position 3, a Gist owned by a different login cannot enable sending by name. At 4, no proof restores eligibility.

### Encrypt, decrypt, sign and verify

- Keep [Saltpack](https://saltpack.org/) as the public message and file format. Write v2 for new messages. Read the supported v1 and v2 encryption and signing profiles, including legacy [stream signatures](../../saltpack/sign.go). Test armored text and binary files against the [Go package](../../saltpack/README.md). Sigchain version selection never changes Saltpack parsing.
- For encryption, display all resolved IDs, remove duplicates by encryption key, and require at least one recipient. Expose anonymous encryption, authenticated encryption and signcryption as distinct modes. Including the sender adds a recipient and must be visible. Do not imply a publicly verifiable signature for ordinary authenticated encryption.
- Sign with an explicitly selected private `kex`. Support attached and detached signatures. For detached verification select the original bytes separately. Preserve input bytes, including newline style. Show signer ID independently from any live identity evidence.
- Show progress and cancellation for large files. Validate final authentication and end-of-stream before presenting success, releasing plaintext or atomically publishing output. Never overwrite the source. Require a destination choice for collisions and ignore untrusted embedded paths. Use plain text display without executing or fetching embedded content.

**Pass condition.** Round-trip text and files with the reference implementation in both directions. Include multiple recipients, anonymous sender, missing private key, altered final block, wrong detached file, cancellation, a full disk and destination collisions. Failures leave no published partial output.

### Secrets and settings

Create, edit, filter and delete passwords and notes while unlocked. Generate passwords using the system random source with unbiased character selection. Mask secrets by default, require explicit reveal or copy and hide them on lock. Settings expose lock interval, clipboard timeout, backup verification date, storage version and redacted diagnostics. No background sync, secret telemetry or automatic public lookup. Verify that a known test secret never appears in logs, crash metadata, restored windows or public search.

## Release sequence

1. Validate the byte format and trust states with [shared fixtures](conformance/vectors.json), a mock directory and mock proof hosts. Test offline and hostile responses before enabling public writes.
2. Ship an internal local-only build for migration, restore, lock and Saltpack interoperability. Require keyboard and VoiceOver access to full IDs, errors and confirmations. Sign and notarize the macOS distribution and test an upgrade and interrupted migration.
3. Enable v2 reads against a compatible test service. Enable publication only after review of writer recovery, checkpoint durability, provider behavior and the public API. Keep legacy data readable throughout. Separately evaluate sync, hardware tokens, additional providers and multi-device signing.
