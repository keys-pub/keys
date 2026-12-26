# Keys Protocol 1

A sender wants to encrypt a file to `alice@github`. The directory suggests an identity. Keys must establish which keys Alice controls, whether she still publishes that identity, whether her history is current and whether someone stealing her laptop next year could open today's transfer.

**Design decision.** Start a new protocol family with post-quantum signatures and hybrid post-quantum encryption. No compatibility reader, converted keys, imported trust, algorithm menu or classical fallback. This replaces an unpublished draft, so version 1 remains available. No app, service or deployed wire format changes with this proposal.

| Decision | Benefit | Cost or boundary |
| --- | --- | --- |
| [ML-DSA-65 for Keys signatures](history.md) | Keys signatures authorize history, content, witness receipts and MLS credentials. Inside MLS, group members sign with ML-DSA-44. | A 1,952-byte public key and 3,309 bytes per signature. No second signature algorithm if ML-DSA itself fails. |
| [One HPKE suite for MLS and Archive](messages.md#suite) | X-Wing, HKDF-SHA384 and ChaCha20-Poly1305. The same AEAD also encrypts file chunks. | Keep archive keys separate from MLS. Each archive recipient adds 1,168 bytes. |
| [Two of three administrators](history.md#3-state-transitions-and-recovery) | A single stolen key cannot authorize changes. From a settled checkpoint, the other two can replace all keys under the same pin. | Two independently protected approvals for each history change. Loss or compromise of a quorum exceeds recovery. |
| [Five of seven witnesses](witnesses.md) | Two operators can be offline. Full mirrors let known contacts continue without a directory. | Five must agree. Each learns the queried identity. |
| [MLS attachments](messages.md#mls-attachments) | One encrypted file serves the current roster. MLS carries its key and digest. Recipients can download later. | Requires a conversation and temporary encrypted storage. A retained file key can expose the file. |

## Conversations

[Messaging Layer Security (MLS)](groups.md) is the only chat protocol. A direct chat starts as a two-member MLS group with stricter membership rules.

| Use | Setup and steady state | Main tradeoff |
| --- | --- | --- |
| [One-to-one chat](groups.md) | Two people share an MLS group. Both must approve its first expansion. | An offline first contact needs a published KeyPackage. Opening the request requires acceptance. A lost device requires a fresh conversation. |
| [Add a third person](groups.md#expanding-a-direct-chat) | A single MLS commit changes the verified audience and moves the same thread to group mode. The newcomer starts at the new epoch. | The group ID links the two stages. Choose a separate group to keep the private conversation open. |
| [Group chat](groups.md) | One MLS application ciphertext per message. Administrators manage later changes. | Membership, ordering and catch-up need durable coordination. The hybrid post-quantum MLS suite is a draft. |
| [Send a file](messages.md#mls-attachments) | Upload one encrypted object and send one 114-byte MLS application payload, even for an offline recipient. | A download needs the original message and object before expiry. |
| [Export an archive](messages.md#archive-envelope) | Create a portable encrypted copy that reopens outside a conversation. | Anyone with a matching archive secret can decrypt a saved copy later. |

**Why MLS?** One protocol lets a private chat grow into a group without sharing earlier messages. Using [Triple Ratchet](https://signal.org/docs/specifications/doubleratchet/) for direct chats would add a second key-management system and require a protocol switch when someone joins.

See the [native macOS requirements](macos.md) and [executable cross-language examples](conformance/README.md).

## Basis for the defaults

NIST finalized [FIPS 203 for ML-KEM](https://csrc.nist.gov/pubs/fips/203/final) and [FIPS 204 for ML-DSA](https://csrc.nist.gov/pubs/fips/204/final) in 2024. Use ML-KEM-768 and ML-DSA-65 for native Keys records. The [MLS suite](groups.md#cryptographic-profile) uses ML-DSA-44 internally. ML-DSA-65 keeps signing within a single standard, with less wire overhead than ML-DSA-87. Requiring a second classical signature on every administrative and witness action would add another verification path. Keep the hybrid hedge for confidentiality, where an observer can record encrypted files now and try to open them years later.

The hybrid HPKE and MLS suites **remain drafts**. Review their [shared parameters](messages.md#suite) together before release. The [Swift fixtures](conformance/fixtures.swift) select the exact KEM, KDF and AEAD in CryptoKit. The [Rust checks](conformance/vectors.rs) verify their IDs and open the resulting archives. Production cryptography stays in Rust.

**What stays separate?** SHA-256 keeps Keys identities, history links and file digests at 32 bytes. MLS uses full SHA-384 for its own hashes. Keep each standard's encodings intact. Sharing HPKE eliminates a second wrapping suite without changing these fields or reducing the strength of administrative signatures. The [MLS client](groups.md#cryptographic-profile) can still require other primitives for standards compliance.

## Why change the existing design?

1. [Keys](https://keys.pub/docs/specs/keys.html) uses a Bech32 identifier containing the public key. `kex` identifies Ed25519 signing material also convertible for X25519 encryption. `kbx` is encryption-only. A verifier with a `kex` ID already has the verification key.
2. A [user proof](https://keys.pub/docs/specs/user.html) signs the key, name and service for posting elsewhere. A second signature on the chain binds those details to a sequence number and URL. The client [checks the posted message](../../user/user.go) against the claim. A missing post removes evidence of control. Revocation changes the chain itself.
3. Each [sigchain](https://keys.pub/docs/specs/sigchain.html) starts at 1, omits the first predecessor and links subsequent statements with SHA-256 of the previous signed serialization. [The Go code](../../sigchain.go) checks the key, order and link and tracks revocations by sequence. The [directory](https://keys.pub/docs/webapi/sigchain.html) stores JSON by key and sequence.
4. [The serializer](../../statement.go) signs ordered, compact JSON with an empty `.sig` value. It then inserts a padded Base64 signature. The [published verification recipe](https://keys.pub/docs/specs/sigchain.html#verifying-the-signature) removes 88 bytes at `[9:97]`. The Go reader extracts those bytes, **decodes JSON to find the signer**, checks the extracted signature against the field, then reserializes, compares and verifies. The comparison protects the exact serialization. The body decoder still runs before authentication.

## What the review changed

**Authentication order.** Putting `kid` first in JSON would preserve quoting, layout and Base64 dependencies. Every native Keys signed record instead starts with a fixed-width identity or signer ID and signed version. The receiver selects keys from a pinned descriptor or fixed verification material, then checks the original contiguous prefix before reading content. The ID is a compact commitment, so a history reader also needs the initial public descriptor. A self-contained signature carries its own verification key without asserting ownership. MLS uses its own bounded decoder and verifies messages before releasing application content.

**History and public claims.** Enforce typed transitions, single active claim, explicit withdrawal and permanent retirement. Link the authenticated prefix, which stays stable across randomized signatures, and verify all approvals separately. Publish a short commitment to the exact claim at the account. This avoids posting thousands of bytes of signatures and repeating identity fields in a second signed format.

**Recovery.** A backup of one all-powerful root helps with loss but gives a thief equal authority. Require two ordinary signatures from separate custodians, following the [threshold authority principle](https://theupdateframework.github.io/specification/latest/#role-root). Never assemble both private keys on one Mac. A writer journal prevents routine accidental forks. It cannot repair a split history automatically.

**Availability.** A cache cannot tell Bob about a revocation he has never seen. Require five of seven witnesses for each identity and mirror public histories. One [receipt format](witnesses.md#one-request-for-one-or-more-identities) covers a single lookup and an optional group lookup. Checking IDs separately by default avoids disclosing an entire contact list together. If Alice loses a signing device, two administrators can replace the set and working keys. Even if the directory and two witnesses are down, Bob can fetch the replacement from a mirror. He must check a new account post after recovery.

**Forward secrecy.** MLS advances sender keys with each message. Recovery after temporary compromise depends on fresh path updates and effective erasure. Attachments use independent file keys inside authenticated MLS messages. A pending download remains exposed to compromise of that key until deletion. Online delivery uses the same format as offline delivery and carries no memory-only guarantee. Exporting an archive deliberately gives up forward secrecy to preserve later access.

## Release gates

Require independent cryptographic review, a second implementation of history replay and delivery, two-member and expanded MLS interoperability, provider validation including malformed inputs, parser fuzzing, multi-chunk interoperability, recovery drills, KeyPackage exhaustion, attachment expiry, crash recovery and restore tests, witness outage and split-view tests, and a reviewed storage and erasure design. Track NIST errata and changes to the pinned drafts. Neither successful fixtures nor standardized components imply FIPS validation or security of this composition.

The design still depends on trustworthy endpoints and independent custody. It cannot prevent an authorized recipient from saving plaintext, detect every reassigned account, recover automatically from control of two administrators, or maintain fresh public status during a prolonged quorum outage. HTTPS proof providers and software distribution also have their own trust and post-quantum migration requirements.
