# Keys Protocol 1

A sender wants to encrypt a file to `alice@github`. The directory suggests an identity. Keys must establish which keys Alice controls, whether she still publishes that identity, whether her history is current and whether someone stealing her laptop next year could open today's transfer.

**Design decision.** Start a new protocol family with post-quantum signatures and hybrid post-quantum encryption. No compatibility reader, converted keys, imported trust, algorithm menu or classical fallback. This replaces an unpublished draft, so version 1 remains available. No app, service or deployed wire format changes with this proposal.

| Decision | Benefit | Cost or boundary |
| --- | --- | --- |
| [ML-DSA-65 for Keys signatures](history.md) | Keys signatures authorize history, content, offers, witnesses, separate MLS credentials and experimental Triple Ratchet frames. Inside MLS, group members sign with ML-DSA-44. | A 1,952-byte public key and 3,309 bytes per signature. No second signature algorithm if ML-DSA itself fails. |
| [X-Wing for file and setup keys](messages.md#suite) | ML-KEM-768 and X25519 together protect Queued, Live and Archive content keys. | Each recipient adds 1,200 bytes. The hybrid HPKE profile is still a draft. |
| [Two of three administrators](history.md#3-state-transitions-and-recovery) | A single stolen key cannot authorize changes. From a settled checkpoint, the other two can replace all keys under the same pin. | Two independently protected approvals for each history change. Loss or compromise of a quorum exceeds recovery. |
| [Five of seven witnesses](witnesses.md) | Two operators can be offline. Full mirrors let known contacts continue without a directory. | Five must agree. Each learns the queried identity. |
| [Queued by default for independent transfers](queued.md) | Prepublished one-time keys let Alice send to an offline recipient. Recorded transfers should stay confidential after all participants erase the relevant secrets. | Finite stock, delayed protection and a single receiving device. Live avoids storing private prekeys. Archive stays reopenable and lacks forward secrecy. |

## Conversations

| Use | Setup and steady state | Main tradeoff |
| --- | --- | --- |
| [One-to-one chat](groups.md) | Two people share an MLS group. Both must approve its first expansion. | Initial setup needs a KeyPackage and acceptance. A lost device requires a fresh conversation. |
| [Add a third person](groups.md#expanding-a-direct-chat) | A single MLS commit changes the verified audience and moves the same thread to group mode. The newcomer starts at the new epoch. | The group ID links the two stages. Choose a separate group to keep the private conversation open. |
| [Group chat](groups.md) | One MLS application ciphertext per message. Administrators manage later changes. | Membership, ordering and catch-up need durable coordination. The hybrid post-quantum MLS suite is a draft. |
| [Independent transfer](messages.md) | A single encrypted object with no persistent conversation. | Requires a fresh prekey per Queued recipient. One failed object need not interrupt other deliveries. |

**Why one chat protocol?** MLS gives both sizes the same authentication, delivery, update and recovery machinery. The app can expand a two-person thread without a new handshake between the existing members or copying private history. MLS advances sender keys on each message. Recovery after a temporary compromise depends on fresh path updates and erasure. An active user's first send after 24 hours without a local update triggers a refresh. A quiet conversation can go longer without one.

The [Triple Ratchet design](sessions.md) remains a separate experiment for comparison. It mixes new classical and post-quantum secrets through conversational traffic and needs a separate protocol for groups. It has no in-place upgrade to MLS. Do not enable it by default, automatically negotiate between protocols or use it as a fallback. Both approaches still need independent review.

See the [native macOS requirements](macos.md) and [executable cross-language examples](conformance/README.md).

## Basis for the defaults

NIST finalized [FIPS 203 for ML-KEM](https://csrc.nist.gov/pubs/fips/203/final) and [FIPS 204 for ML-DSA](https://csrc.nist.gov/pubs/fips/204/final) in 2024. Use their middle parameter sets for this profile. ML-DSA-65 keeps signing within a single standard, with less wire overhead than ML-DSA-87. Requiring a second classical signature on every administrative and witness action would add another verification path. Keep the hybrid hedge for confidentiality, where an observer can record encrypted files now and try to open them years later.

The hybrid suite **remains a draft**. The [IETF HPKE work](https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/) specifies how hybrid KEMs fit into HPKE. Pin the exact drafts in the [wire profile](messages.md#suite) and review changes before release. Rust support exists in [ml-dsa](https://docs.rs/ml-dsa/0.1.3/ml_dsa/) and [hpke](https://docs.rs/hpke/0.15.3/hpke/kem/). Apple exposes [ML-DSA-65](https://developer.apple.com/documentation/cryptokit/mldsa65) and [X-Wing HPKE](https://developer.apple.com/documentation/cryptokit/hpke/ciphersuite/xwingmlkem768x25519_sha256_aes_gcm_256). The Swift fixture writer is an independent interoperability check. Production cryptography stays in Rust.

## Why change the existing design?

1. [Keys](https://keys.pub/docs/specs/keys.html) uses a Bech32 identifier containing the public key. `kex` identifies Ed25519 signing material also convertible for X25519 encryption. `kbx` is encryption-only. A verifier with a `kex` ID already has the verification key.
2. A [user proof](https://keys.pub/docs/specs/user.html) signs the key, name and service for posting elsewhere. A second signature on the chain binds those details to a sequence number and URL. The client [checks the posted message](../../user/user.go) against the claim. A missing post removes evidence of control. Revocation changes the chain itself.
3. Each [sigchain](https://keys.pub/docs/specs/sigchain.html) starts at 1, omits the first predecessor and links subsequent statements with SHA-256 of the previous signed serialization. [The Go code](../../sigchain.go) checks the key, order and link and tracks revocations by sequence. The [directory](https://keys.pub/docs/webapi/sigchain.html) stores JSON by key and sequence.
4. [The serializer](../../statement.go) signs ordered, compact JSON with an empty `.sig` value. It then inserts a padded Base64 signature. The [published verification recipe](https://keys.pub/docs/specs/sigchain.html#verifying-the-signature) removes 88 bytes at `[9:97]`. The Go reader extracts those bytes, **decodes JSON to find the signer**, checks the extracted signature against the field, then reserializes, compares and verifies. The comparison protects the exact serialization. The body decoder still runs before authentication.

## What the review changed

**Authentication order.** Putting `kid` first in JSON would preserve quoting, layout and Base64 dependencies. Every native Keys signed record instead starts with a fixed-width identity or signer ID and signed version. The receiver selects keys from a pinned descriptor or fixed verification material, then checks the original contiguous prefix before reading content. The ID is a compact commitment, so a history reader also needs the initial public descriptor. A self-contained signature carries its own verification key without asserting ownership.

**History and public claims.** Enforce typed transitions, single active claim, explicit withdrawal and permanent retirement. Link the authenticated prefix, which stays stable across randomized signatures, and verify all approvals separately. Publish a short commitment to the exact claim at the account. This avoids posting thousands of bytes of signatures and repeating identity fields in a second signed format.

**Recovery.** A backup of one all-powerful root helps with loss but gives a thief equal authority. Require two ordinary signatures from separate custodians, following the [threshold authority principle](https://theupdateframework.github.io/specification/latest/#role-root). Never assemble both private keys on one Mac. A writer journal prevents routine accidental forks. It cannot repair a split history automatically.

**Availability.** A cache cannot tell Bob about a revocation he has never seen. Lowering the vote count during an outage would undermine that check. Replace the previous three-of-four proposal with a larger quorum and mirrored histories. If Alice loses a signing device, two administrators can replace the set and working keys. Even if the directory and two witnesses are down, Bob can fetch the replacement from a mirror. He must check a new account post after recovery.

**Forward secrecy.** Hybrid encryption to a reusable key still permits that key to decrypt old ciphertext. Give every recipient a fresh key per transfer. [Queued](queued.md#what-comes-from-signal) adapts Signal’s prekey idea to offline files and messages. Live keeps the one-use key only in memory. Archive explicitly preserves the ability to reopen. An unread Queued file is exposed if someone copies its waiting private key. Deletion on the receiving device determines when that exposure ends.

## Release gates

Require independent cryptographic review, a second implementation of history replay and delivery, two-member and expanded MLS interoperability, provider validation including malformed inputs, parser fuzzing, multi-chunk interoperability, recovery drills, prekey exhaustion, crash-safe consumption and restore tests, witness outage and split-view tests, and a reviewed storage and erasure design. Track NIST errata and changes to the pinned drafts. Neither successful fixtures nor standardized components imply FIPS validation or security of this composition.

The design still depends on trustworthy endpoints and independent custody. It cannot prevent an authorized recipient from saving plaintext, detect every reassigned account, recover automatically from control of two administrators, or maintain fresh public status during a prolonged quorum outage. HTTPS proof providers and software distribution also have their own trust and post-quantum migration requirements.
