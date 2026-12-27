# Keys Protocol 1

A sender wants to encrypt a file to `alice@github`. The directory suggests an identity. Keys must establish which keys Alice controls, whether she still publishes that identity, whether her history is current and whether someone stealing her laptop next year could open today's transfer.

**Design decision.** Start a new protocol family with post-quantum signatures and hybrid post-quantum encryption. No compatibility reader, converted keys, imported trust, algorithm menu or classical fallback. This replaces an unpublished draft, so version 1 remains available. No app, service or deployed wire format changes with this proposal.

| Decision | Benefit | Cost or boundary |
| --- | --- | --- |
| [Cryptographic migration](transitions.md) | Two release custodians can stop an affected profile without SHA-384. Only the identity owners authorize a planned move. | Expired status pauses new use. Loss of trust before a move requires independent verification. |
| [ML-DSA-44 and SHA-384](history.md) | Keys and the selected MLS suite share a signature scheme and hash function. | NIST signature category 2. A public key takes 1,312 bytes and a signature takes 2,420 bytes. |
| [Full IDs](history.md#1-identity-and-authority) | One 48-byte SHA-384 value per identity or signing key. | Each ID takes 88 Bech32m characters. Compare the entire ID. |
| [One HPKE suite for MLS and Archive](messages.md#suite) | X-Wing, HKDF-SHA384 and ChaCha20-Poly1305. The same AEAD also encrypts file chunks. | Keep archive keys separate from MLS. Each archive recipient adds 1,168 bytes. |
| [Two of three administrators](history.md#3-state-transitions-and-recovery) | A single stolen key cannot authorize changes. From a settled checkpoint, the other two can replace all keys under the same pin. | Two independently protected approvals for each history change. Loss or compromise of a quorum exceeds recovery. |
| [Five of seven witnesses](witnesses.md) | Two operators can be offline. Full mirrors let known contacts continue without a directory. | Five must agree. Each learns the queried identity. |
| [MLS attachments](messages.md#mls-attachments) | One encrypted file serves the current roster. MLS carries its key and digest. Recipients can download later. | Requires a conversation and temporary encrypted storage. A retained file key can expose the file. |

## If a primitive becomes untrustworthy

The priority is to retain a way to **stop unsafe use** even if the affected cryptography can no longer authenticate a replacement. A version number identifies the rules. It cannot tell Alice when those rules have stopped being safe.

- [While both profiles are trusted](transitions.md#planned-move-while-both-profiles-are-trustworthy), create fresh keys. Have both identities approve the exact move, verify both public histories and confirm the new pin. The old identity closes permanently.
- [After trust is lost](transitions.md#emergency-after-trust-is-lost), stop the affected profile. A contact who missed the safe window verifies a fresh identity independently. Rebuild MLS groups and reassess old files. New keys cannot repair already exposed data.
- [The stop instruction](transitions.md#independent-status-record) uses two of three separate, pinned release keys and pure signatures on fixed bytes. Its verification needs no SHA-384. Cached authorization lasts at most seven days. A client without fresh status pauses new trust decisions, signing and encryption. Offline recovery of existing files has separate rules.

An independently authenticated software update is required to install a new profile. Status signers cannot assign a new identity to a contact. There is no automatic algorithm negotiation. **No production successor is defined yet.**

## Conversations

[Messaging Layer Security (MLS)](groups.md) is the only chat protocol. A direct chat starts as a two-member MLS group with stricter membership rules.

| Use | Setup and steady state | Main tradeoff |
| --- | --- | --- |
| [One-to-one chat](groups.md) | Two people share an MLS group. Both must approve its first expansion. | An offline first contact needs a published KeyPackage. Opening the request requires acceptance. A lost device requires a fresh conversation. |
| [Add a third person](groups.md#expanding-a-direct-chat) | A single MLS commit changes the verified audience and moves the same thread to group mode. The newcomer starts at the new epoch. | The group ID links the two stages. Choose a separate group to keep the private conversation open. |
| [Group chat](groups.md) | One MLS application ciphertext per message. Administrators manage later changes. | Membership, ordering and catch-up need durable coordination. The hybrid post-quantum MLS suite is a draft. |
| [Send a file](messages.md#mls-attachments) | Upload one encrypted object and send one 130-byte MLS application payload, even for an offline recipient. | A download needs the original message and object before expiry. |
| [Export an archive](messages.md#archive-envelope) | Create a portable encrypted copy that reopens outside a conversation. | Anyone with a matching archive secret can decrypt a saved copy later. |

**Why MLS?** One protocol lets a private chat grow into a group without sharing earlier messages. Using [Triple Ratchet](https://signal.org/docs/specifications/doubleratchet/) for direct chats would add a second key-management system and require a protocol switch when someone joins.

See the [native macOS requirements](macos.md) and [executable cross-language examples](conformance/README.md).

## Basis for the defaults

Use the signature and hash choices from [MLS suite `0x0020`](groups.md#cryptographic-profile) across the Keys protocol. This leaves one signature parameter set and one application hash algorithm to implement, test and review in the application. Generate independent keys for each role. The hybrid KEM still combines [ML-KEM-768](https://csrc.nist.gov/pubs/fips/203/final) with X25519.

**Signature tradeoff.** Under [FIPS 204 §§3.6.1 and 4](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf), ML-DSA-44 provides category 2 and ML-DSA-65 provides category 3 when the key generator meets the specified randomness requirements. This design accepts the lower margin for long-lived administrative, content and witness signatures to reduce key and signature sizes. MLS already uses ML-DSA-44. Two independent approvals protect against loss or theft of one key. They do not increase the algorithm's category. A category 3 requirement for durable signatures would justify retaining a second parameter set.

**Hash tradeoff.** Use all 48 bytes of SHA-384 for history links, working epochs, witness commitments, MLS hashes, file digests and archive bindings. [NIST lists](https://csrc.nist.gov/projects/hash-functions) 192 bits of collision resistance for SHA-384 and 128 for SHA-256. A longer hash cannot compensate for a lower signature category. It adds 16 bytes per full digest and can increase file hashing time.

### Full identifiers

Use all 48 bytes of each domain-separated SHA-384 digest for [identity and signing key IDs](history.md#1-identity-and-authority). Each ID fits in 88 [Bech32m characters](https://bips.dev/350/). The checksum helps detect copying errors. It supplies no authentication. Pin the actual public descriptor alongside the ID and history. A matching ID cannot settle a conflict between different descriptors.

### Encoded sizes

| Encoded object | Earlier ML-DSA-65 and SHA-256 draft | Protocol 1 |
| --- | ---: | ---: |
| Signing public key | 1,952 B | 1,312 B |
| Raw signature | 3,309 B | 2,420 B |
| Identity in Bech32m | 63 characters | 88 characters |
| Creation frame with two approvals | 9,861 B | 7,475 B |
| Recovery frame with two approvals | 15,717 B | 11,411 B |
| Standalone signature record | 5,431 B | 3,982 B |
| Keys credential inside MLS | 3,438 B | 2,613 B |
| Attachment descriptor | 114 B | 130 B |
| One witness request and response, 1 ID | 3,483 B | 2,658 B |
| One witness request and response, 256 IDs | 21,843 B | 29,178 B |

The earlier draft was unpublished. A [witness batch](witnesses.md#one-request-for-one-or-more-identities) carries two hashes per additional identity. Above 26 identities, longer hashes outweigh the smaller signature. Figures exclude transport, profile status and history downloads. File keys, HPKE recipient slots and chunk tags keep their existing sizes.

**Scope.** Preserve SHAKE inside ML-DSA, SHA-3 and SHAKE inside the hybrid KEM, and standard MLS processing. Random message IDs and file keys stay 32 bytes. The [MLS client](groups.md#cryptographic-profile) still has standards obligations outside the selected suite. The hybrid HPKE and MLS suites **remain drafts**. Review their [shared parameters](messages.md#suite) before release. The [Swift fixtures](conformance/README.md) use OpenSSL for ML-DSA-44 and CryptoKit for hashing and encryption. Production cryptography stays in Rust.

## Why change the existing design?

1. [Keys](https://keys.pub/docs/specs/keys.html) uses a Bech32 identifier containing the public key. `kex` identifies Ed25519 signing material also convertible for X25519 encryption. `kbx` is encryption-only. A verifier with a `kex` ID already has the verification key.
2. A [user proof](https://keys.pub/docs/specs/user.html) signs the key, name and service for posting elsewhere. A second signature on the chain binds those details to a sequence number and URL. The client [checks the posted message](../../user/user.go) against the claim. A missing post removes evidence of control. Revocation changes the chain itself.
3. Each [sigchain](https://keys.pub/docs/specs/sigchain.html) starts at 1, omits the first predecessor and links subsequent statements with SHA-256 of the previous signed serialization. [The Go code](../../sigchain.go) checks the key, order and link and tracks revocations by sequence. The [directory](https://keys.pub/docs/webapi/sigchain.html) stores JSON by key and sequence.
4. [The serializer](../../statement.go) signs ordered, compact JSON with an empty `.sig` value. It then inserts a padded Base64 signature. The [published verification recipe](https://keys.pub/docs/specs/sigchain.html#verifying-the-signature) removes 88 bytes at `[9:97]`. The Go reader extracts those bytes, **decodes JSON to find the signer**, checks the extracted signature against the field, then reserializes, compares and verifies. The comparison protects the exact serialization. The body decoder still runs before authentication.

## What the review changed

**Authentication order.** Putting `kid` first in JSON would preserve quoting, layout and Base64 dependencies. Native identity, witness, content and credential records start with a fixed-width identity or signer ID and signed version. The separate release status record selects fixed signer slots without hashing. The receiver selects keys from a pinned descriptor or fixed verification material, then checks the original contiguous prefix before reading content. A history reader checks the initial public descriptor against the full ID and any saved descriptor. A self-contained signature carries its own verification key without asserting ownership. MLS uses its own bounded decoder and verifies messages before releasing application content.

**History and public claims.** Enforce typed transitions, single active claim, explicit withdrawal and permanent retirement. Link the authenticated prefix, which stays stable across randomized signatures, and verify all approvals separately. Publish a short commitment to the exact claim at the account. This avoids posting thousands of bytes of signatures and repeating identity fields in a second signed format.

**Recovery.** A backup of one all-powerful root helps with loss but gives a thief equal authority. Require two ordinary signatures from separate custodians, following the [threshold authority principle](https://theupdateframework.github.io/specification/latest/#role-root). Never assemble both private keys on one Mac. A writer journal prevents routine accidental forks. It cannot repair a split history automatically.

**Availability.** A cache cannot tell Bob about a revocation he has never seen. Require five of seven witnesses for each identity and mirror public histories. One [receipt format](witnesses.md#one-request-for-one-or-more-identities) covers a single lookup and an optional group lookup. Checking IDs separately by default avoids disclosing an entire contact list together. If Alice loses a signing device, two administrators can replace the set and working keys. Even if the directory and two witnesses are down, Bob can fetch the replacement from a mirror. He must check a new account post after recovery.

**Forward secrecy.** MLS advances sender keys with each message. Recovery after temporary compromise depends on fresh path updates and effective erasure. Attachments use independent file keys inside authenticated MLS messages. A pending download remains exposed to compromise of that key until deletion. Online delivery uses the same format as offline delivery and carries no memory-only guarantee. Exporting an archive deliberately gives up forward secrecy to preserve later access.

## Release gates

Require [a rehearsed migration and emergency stop](transitions.md#required-rehearsal-before-release), independent cryptographic review, a second implementation of history replay and delivery, two-member and expanded MLS interoperability, provider validation including malformed inputs, parser fuzzing, multi-chunk interoperability, recovery drills, KeyPackage exhaustion, attachment expiry, crash recovery and restore tests, witness outage and split-view tests, and a reviewed storage and erasure design. Track NIST errata and changes to the pinned drafts. Neither successful fixtures nor standardized components imply FIPS validation or security of this composition.

The design still depends on trustworthy endpoints and independent custody. It cannot prevent an authorized recipient from saving plaintext, detect every reassigned account, recover automatically from control of two administrators, or maintain fresh public status during a prolonged quorum outage. HTTPS proof providers and software distribution also have their own trust and post-quantum migration requirements.
