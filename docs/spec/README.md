# Keys.pub Protocol 2

**Design draft · December 2026.** Alice generates one signing key. She signs one entry, called Create. That starts a *sigchain*, an ordered record of her public assertions. She can stop there and sign a document. Bob needs just her public contact, the original document and its signature. He can check all three offline, without creating an identity.

When Alice adds a phone, she signs a [private certificate](devices.md#private-permissions) for its key. Every public event carries a [416-byte registry](history.md#padded-device-registry), from an otherwise empty Create to a full set of eight devices. Someone with the certificate can check that phone. Everyone else sees eight fresh values with no names or occupancy count. Public activity and timing remain visible. The owner can stay offline between changes. No directory, scheduled check, witness or selected administrator.

**One identity, two separate decisions.** The owner decides which keys may act. Each MLS conversation decides which of them participate. A withdrawal stops new reliance as each reader learns it. A group Commit changes who receives future messages. Nobody has to publish a device list or sign a second chain.

**Before a large transfer**, Bob can check the [signed document header](messages.md#verify-the-header-first) and the stated size. A receiving peer or spool also controls who may use its resources through a [private upload route](delivery.md). That step is only for network delivery. No additional key is needed to sign or verify a local file.

## Read in order

| Step | What becomes possible | What the user must add |
| --- | --- | --- |
| 1. [One key and one sigchain](history.md) | Give someone an offline contact and compare an 88-character ID and current history. | One signing key and a current owner journal. |
| 2. [Sign one file](messages.md#signed-content) | Verify exact bytes and signer authority. | Nothing else. Signing a file does not append an event. |
| 3. [Prove an account](claims.md) | Publish and revoke a signed GitHub, GitLab or HTTPS claim. | A public resource for the initial post. Withdrawal works without it. |
| 4. [Introduce a contact](introductions.md) | Exchange a private, scoped statement about a key someone checked. | Consent and a local decision about the introducer. No inherited trust. |
| 5. [Enroll and lose a device](devices.md) | Register a device privately in the public history, then remove it. | A fresh signer on each device. Protect owner control independently before relying on recovery. |
| 6. [Send or keep a file](messages.md) | Deliver a file through a chat, or export a portable Archive. | An accepted conversation for sending. Separate, explicitly selected decryption grants for Archive. |
| 7. [Two people, three devices](groups.md) | Message offline contacts, admit devices and expand to a group. | A fresh MLS leaf for each admitted device. A single-use package before an offline start. |
| 8. [Receive an upload](delivery.md) | Decide before the body and limit denial of service. | For pushes, one privately approved route, a dedicated route key and finite budgets. |
| 9. [Reconnect and recover](reconnect.md) | Compare pending removals even on matching heads. Catch up, reconcile a split or review a fresh join. | Verified evidence, a continuing membership and an independent private route for repair. |
| 10. [Replace cryptography](transitions.md) | Block a dependency locally or change one purpose independently. | Reviewed software and independent verification wherever trust was lost. |
| 11. [Build for macOS](macos.md) | Implement workflows in a new Rust core and native Swift frontend. | Tested storage, provider, recovery and user-interface contracts. |

These chapters specify one design. Layouts, state transitions, limits and rejection rules are requirements for an implementation of this draft. Explanations and examples convey intent. The [executable checks](conformance/README.md) exercise selected requirements. There is no claim of a production implementation, security proof or completed MLS interoperability.

## The lost laptop test

Alice and Bob each start with a key. Each enrolls a device for chat. Alice adds her phone to their direct conversation. It remains private to two people. Both may later approve adding Carol or start a separate group and leave the original conversation untouched.

Suppose Alice has the same two devices in both an existing direct chat and a group. Her Mac disappears while Bob is offline.

1. Alice uses her separately held owner and current writer record to sign a new snapshot omitting the lost Mac and share the updated contact. It closes the Mac's grant and its linked Archive keys. Her phone, separately held recovery key and personal ID survive.
2. On learning of the removal, each sender stops new use of the Mac and pauses affected sends. A surviving eligible endpoint can commit its removal in each group, including the direct group. Until informed, Bob may still send under the earlier roster.
3. The replacement generates its own fresh secrets. A new grant and each conversation's approval are separate steps. The replacement receives future traffic only. Reading stored history and reopening saved files require their own surviving material.

Losing the owner is different. If the owner secret could have been copied or two authenticated histories conflict, freeze the disputed identity. Re-establish a new identity independently. No signature by the disputed key can determine who should control it.

A restored owner key without a [current, exclusive writer](devices.md#current-writer-after-interruption) cannot safely continue the sigchain or issue private permissions. A new conversation admission cannot restore old message keys. Conversely, leaving a group does not require withdrawing a healthy phone everywhere. A [deliberate return](groups.md#return-after-removal) can keep its active device grant with new consent, new MLS keys and a new join boundary.

An offline member with its original signer and group state first tries [ordinary catch-up](reconnect.md#ordinary-catch-up). A historical Add can outlive the provider's acceptance window. A reviewed replacement can restore future traffic after an independently verified gap. An approved [joint replacement](reconnect.md#one-replacement-procedure) can also restore two devices that missed their first Welcomes together. Neither operation can replace a lost signer, restore old messages or cancel an expulsion.

## What the ID means

The short ID fingerprints the owner key and format. A full contact adds the key and public history. It can verify a claim, introduction or direct owner signature. To use a delegated key, check its exact private certificate and continuous registration through the observed head. A contact alone cannot enumerate devices. An omission after enrollment permanently closes the grant, including when learned through someone else’s copy of the contact.

A verified history is the longest unambiguous prefix that a particular reader has observed. It cannot prove freshness, uniqueness of a human being, exclusive possession or that all devices have heard the news. A service can withhold evidence. Keep authority, direct comparison, introduced attribution, site observation and membership separate. Never silently import trust.

## Cryptographic choices

The family is called **Keys.pub Protocol 2**. The five [typed format selectors](transitions.md#format-registry) are independent. I3 identities and S3 documents use `03`. C2, A2 and D2 use `02` in their respective contexts. No compatibility mode, imported authority or migration from earlier draft bytes. Never auto-select a suite offered by a peer.

| Purpose | Pinned design | Main tradeoff |
| --- | --- | --- |
| I3 identity and durable signing, S3 documents | Pure [ML-DSA-65](https://csrc.nist.gov/pubs/fips/204/final) with full SHA-384 commitments and [HMAC-SHA-384](history.md#padded-device-registry) registry tags | Supports a [hardware signing path](devices.md#hardware-and-passkeys). Costs 640 extra public-key bytes and 889 extra signature bytes over ML-DSA-44. |
| C2 chat | MLS 1.0, [proposed suite 0x0020](https://datatracker.ietf.org/doc/html/draft-ietf-mls-pq-ciphersuites-09#section-2.9) | One direct and group protocol. Its leaf signatures remain ML-DSA-44, requiring two parameter sets. |
| A2 Archive and C2 MLS HPKE | [X-Wing](messages.md#suite) combining ML-KEM-768 and X25519, HKDF-SHA384, ChaCha20-Poly1305 | Reuse providers with fresh role-specific keys. Durable recipient keys deliberately lack forward secrecy. |
| D2 upload admission | ML-DSA-65 over a challenge, scope, exact size and SHA-384 digest | Separate per-route key and a round trip before bulk data. A relay can enforce its own limits without a public device list. |
| Application identifiers, history and commitments | All 48 bytes of SHA-384 | Larger IDs. A shared hash creates a shared migration dependency. |

[ML-KEM](https://csrc.nist.gov/pubs/fips/203/final) and ML-DSA are standards. The selected hybrid HPKE and post-quantum MLS integrations remain drafts. A2 and C2 share primitive implementations, never secrets. Standard internal hash functions stay intact. This design makes no prediction about the pace of AI or the safety of any primitive forever. A C2-only change need not alter owner pins. Loss of confidence in SHA-384 can affect all five formats and require fresh independent verification.

### Encoded sizes

| Object | Bytes |
| --- | ---: |
| Owner or device public key / signature | 1,952 / 3,309 |
| MLS leaf signing public key / signature | 1,312 / 2,420 |
| Identity or signer ID | 48 (88 Bech32m characters) |
| Registry in every event | 416 (32-byte nonce and eight 48-byte slots) |
| Create, Update or Retire | 3,831 |
| First binary contact | 5,834 (7,804 characters in full text form) |
| Pairing proof / private Device certificate | 3,495 / 5,360 |
| Claim, Introduce or corresponding public withdrawal | 3,879 |
| Private A2 certificate / HPKE recipient slot | 4,624 / 1,168 |
| Private withdrawal of G or J | 3,407 |
| S3 signature record / C2 credential identity | 5,512 / 3,503 |
| C2 attachment descriptor | 130 |
| D2 challenge / signed request / Ready | 82 / 3,439 / 82 |
| C2 signed offer binding for admission or replacement | 82 |

## Why these choices

- [Keys.pub Protocol 1](https://keys.pub/v1/) made a public-key identifier and one sigchain useful immediately. Its [signature recipe](https://keys.pub/docs/specs/sigchain.html#verifying-the-signature) relies on a fixed JSON text position. I3 starts with a key ID and explicit version, authenticates the received bytes and only then interprets the event. Its independent post-quantum signing and encryption keys have no equivalent public conversion.
- [Keybase](https://book.keybase.io/docs/teams/puk) illustrates device-level revocation. One owner publishes fixed snapshots without a directory. Publishing an explicit device list would expose the roster. Private notices alone could leave verifiers uninformed after they received a newer contact. A tree with private paths would require proof updates or more disclosure. Eight fresh slots let an existing verifier check later contacts independently. It has to be available for authority changes. A device may not appoint its own replacement.
- [OpenPGP](https://www.rfc-editor.org/rfc/rfc9580.html#section-5.2.3.21) separates certification from trusting someone to introduce others. Start with one-hop scoped decisions. Do not publish everyone's social graph.
- [Triple Ratchet](https://signal.org/docs/specifications/doubleratchet/) would add a second messaging state machine and require a boundary when expanding a conversation. MLS already gives each device a leaf, can start asynchronously and covers both group sizes. The application still has to solve delivery, authority and partitions.
- One integrated cryptographic profile would simplify dispatch. It would also force a new identity for an unrelated file change. Typed versions and an explicit allowlist limit this cost without negotiating unreviewed combinations.

### Shared checks

Use one [typed proof history](history.md) for account claims and introductions, one [staging and chunk reader](messages.md#one-reader-two-release-decisions) for files, one [reservation procedure](groups.md#one-reservation-per-operation) for joining a group and one [final approval check](transitions.md#one-release-check) across workflows. Bind each decision to its original purpose. Changing the intended audience, device, policy or group point invalidates the relevant approvals. A public proof cannot grant authority. For chat use one [signed offer](groups.md#invitations-and-joining), one [typed Commit constructor](groups.md#construct-exactly-the-approved-change) and one [durable join](groups.md#one-durable-join). Use the same [Acceptance frame](groups.md#one-acceptance-frame) for offers and replacement. Require each intent's own authorization. A selected change can create pending deliveries. Only the final release check can send them.

### Recovery in order

1. Resolve pending candidates locally. Compare verified points and relevant private withdrawals and all shareable expulsion decisions, even on identical histories. A [shorter reply](reconnect.md#decisions-alongside-the-path) can still require proof. Replay eligible original handshakes in order.
2. For an installed split, preserve every removal and recheck prior conclusions on the selected path, reconcile the accepted history and keep healthy leaves. Replace only the qualified stranded endpoints. A blocked prefix or failed join requires personal handoff and explicit approval.
3. After an [interrupted replacement](reconnect.md#interrupted-re-entry), resolve each target independently. Never infer non-installation from silence. Keep spent packages distinct from expired, proven unused packages that were durably cancelled and erased. Never reuse either. Actual device loss requires withdrawal and a fresh grant.
4. Preserve the [verified membership interval](groups.md#return-after-removal). A newcomer does not acquire earlier history. A [local save](messages.md#saving-after-a-group-change) by an uninterrupted recipient never redistributes a pending file.

This pre-release draft requires a clean start. I3 requires a signed snapshot in every event. Its ID, signer fingerprints, permissions, proofs, S3 headers and C2 policy and credentials bind identity format `03`. Reject every earlier identity layout. S3 puts the signed header first and replaces S2. A2 selects S3 explicitly for signed files. D2 controls network uploads. No suffix reader or automatic fallback. Reject old public device and Archive operations. Never reinterpret a previously stored pin, owner signing restriction, permission or MLS state. Probe carries a 56-byte installed point and Reconnect has five operations. Reject unassigned operation `05`. After publication apply the [version rules](transitions.md#format-registry).

## Before release

Require independent specification and security review, a second history implementation, maintained providers and validated input handling, fuzzing, review of current standards and errata, two interoperating MLS implementations, secure storage and erasure tests, backup and lost-device drills, partition tests with real transports, [admission and load checks](delivery.md#transport-and-limits-of-protection) at the actual first hop, adapter checks on authorized test accounts, hardware and optional passkey recovery tests, and [offline migration rehearsals](transitions.md#required-rehearsal-before-release). Require [signer qualification](history.md#signing-provider-contract), [all-leaf admission checks](groups.md#check-the-whole-tree-before-inviting), bounded shared Welcome storage and [detached handshake validation](reconnect.md#what-the-mls-adapter-must-supply). Keep unsupported workflows disabled. Require private decision exchange on equal heads, interrupted first use of a package, reviewed re-entry after blocked catch-up and a batch in which every affected device consents. Test same-point decision races through durable handoff, interrupted replacements after closure, bounded private disclosure, delayed generations and [key deletion](groups.md#delayed-generations). Keep unattended repair disabled until these conditions are demonstrated.
