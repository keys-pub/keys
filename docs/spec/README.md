# Keys.pub Protocol 2

**Draft.** Keys.pub Protocol 2 starts with wire profile `01`. The protocol number names this design. The profile byte selects its encoding and algorithms. The [original protocol](https://keys.pub/v1/) has a different format.

Alice creates [one key and one sigchain](history.md#start-with-one-key). She signs a file and posts a claim on GitHub. Bob can verify the signature and the signed claim offline with her contact file. He can check the public post directly. He needs no key of his own for verification.

Alice and Bob can [start a private chat and add Carol](groups.md#from-one-key-to-a-group) using those same one-key identities. Each authorizes a separate MLS leaf. Messages, files and membership changes stay out of the public sigchain. No keys.pub account, coordinator or shared server is required.

For offline owner custody or a portable Archive, Alice can [add working keys](history.md#add-working-keys) in one signed event. Her ID and earlier claims stay the same. Bob compares the new checkpoint before using the new keys.

**Design decision.** Start a new protocol family with one owner key per identity, direct verification and peer delivery. The owner signs each change once. Users control which profiles to trust locally. There is no periodic check-in. The protocol has no compatibility reader, imported trust or fallback suite. This is a draft with test examples. It changes no deployed app or wire format.

| Decision | Benefit | Limit |
| --- | --- | --- |
| [One key and one history](history.md#start-with-one-key) | Sign, manage claims and authorize fresh chat keys. Add or rotate working keys without changing the ID. | Signing directly unlocks the owner. Suspected owner compromise requires a new identity. |
| [One ID for signing and encryption](history.md#one-id-for-both-roles) | Paste the self-contained ID or import a contact file to recover the public keys installed so far offline. | The short ID alone needs a saved contact. No global lookup or assurance of freshness. |
| [Public claims](claims.md) | Sign a link to GitHub, GitLab or an HTTPS host. Revoke it through the same history, even after losing site access. | The site's response is evidence at check time. Public links expose the association and never grant personal trust. |
| [Independent migration](transitions.md) | A new pin can be verified without using the old algorithm. | Every contact has to compare again. A disconnected user can miss a warning indefinitely. |
| [MLS for conversations](groups.md) | One protocol for two people and larger groups, with one encrypted message per send. | Peers can see different rosters until they reconnect. Repairs require an independent verified channel. |
| [Send a file](messages.md#mls-attachments) | Give the current roster the file key inside MLS and transfer one encrypted blob. | The recipient needs the message and the blob before expiry. |
| [Export an archive](messages.md#archive-envelope) | A portable encrypted file reopens with the original Archive secret, independent of chat state. | Deliberately lacks forward secrecy. |

## How trust changes

1. **First contact.** The app verifies the bundle. Compare the complete profile, ID, sequence and head against the owner's trusted display. A signature alone cannot bind a local label to a person.
2. **Optional claim.** Check the signed link and the public post separately. A claim or withdrawal advances the history without replacing the working keys. It never confirms an owner or an unreviewed rotation.
3. **Add or change working keys.** The owner signs the next event and shares the updated bundle directly. Recipients reject rollback, freeze conflicting histories and compare the new checkpoint before using new keys. A [planned rotation on the same trusted device](groups.md#rotating-on-the-same-device) can keep chats in place by changing the MLS credential. A new or suspect device requires a fresh join. A verified retirement closes that identity.
4. **Owner loss or algorithm change.** Verify a new identity independently. If an algorithm is suspect, [block the profile on this device](transitions.md#local-policy). Never use a suspect history to decide which replacement to trust. Refresh keys, rebuild chats and assess existing files. An update cannot repair already exposed data.

## Conversations

Follow the [three-person walkthrough](groups.md#from-one-key-to-a-group) and [check its example bytes](conformance/README.md#from-three-keys-to-a-group). The sigchain answers who can authorize a device. MLS answers who belongs to this conversation and which keys protect the next message. The two kinds of change advance independently.

A direct chat is an MLS group with two peers and stricter membership rules. [Adding a third person](groups.md#expanding-a-direct-chat) requires consent from both original participants through a normal MLS proposal and Commit. They are separate actions by distinct people. The newcomer gets no earlier conversation or file keys. [Starting a separate group](groups.md#starting-a-separate-group) uses fresh invitations and preserves the private threads. Using [Triple Ratchet](https://signal.org/docs/specifications/doubleratchet/) as well would require a second chat implementation and a protocol switch during expansion.

**Changing membership.** Any current administrator can act without waiting for a scheduled turn or a timer. On reconnection, compare [concurrent changes](groups.md#concurrent-group-changes), carry forward removals and [repair the existing group](reconnect.md) with fresh keys for stranded members. The group ID and local conversation stay intact. Members added only on a discarded history need fresh approval. Recovery can wait for evidence or a trusted administrator. No protocol can recall data delivered during the split.

Peers exchange one-time KeyPackages directly. An unused package enables a first message to be prepared for an offline contact. Each participant stores outgoing ciphertext locally and can hand it off later. Delivery requires a path to the recipient. See [peer exchange](groups.md#ordering-and-offline-delivery) and the [native Swift app with Rust core](macos.md).

## Basis for the defaults

[MLS suite `0x0020`](groups.md#cryptographic-profile) and Protocol 2 share ML-DSA-44, SHA-384 and the same [HPKE suite](messages.md#suite) for MLS and Archive. The hybrid X-Wing KEM combines [ML-KEM-768](https://csrc.nist.gov/pubs/fips/203/final) with X25519. HPKE uses HKDF-SHA384 and ChaCha20-Poly1305. Use separate keys and contexts for every role. Preserve the standard internal SHAKE and SHA-3 operations of the underlying primitives. The selected hybrid suites remain drafts.

**Signature tradeoff.** [FIPS 204 §§3.6.1 and 4](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf) places ML-DSA-44 in category 2 and ML-DSA-65 in category 3 when generation meets the strength requirements. The design accepts the smaller margin in exchange for one parameter set and smaller keys and signatures. Require a generator providing at least 192 bits of security strength for ML-DSA-44 key generation.

**Hash tradeoff.** Use all 48 bytes of SHA-384, including for [identity and signing key IDs](history.md#1-identity-and-authority). [NIST lists](https://csrc.nist.gov/projects/hash-functions) 192 bits of collision resistance for SHA-384. It adds 16 bytes per digest compared with SHA-256. It does not increase the signature category. The Bech32m checksum helps with copying errors. Always pin the full public key alongside the ID.

### Encoded sizes

| Object | Profile `01` |
| --- | ---: |
| Owner or content signing public key | 1,312 bytes |
| Raw signature | 2,420 bytes |
| Identity or signer ID | 48 bytes, 88 Bech32m characters |
| Archive public key | 1,216 bytes |
| One-key Create event | 2,526 bytes |
| Create with pair, Install or rotate (`02`), or RotateInPlace | 5,054 bytes |
| Claim or RevokeClaim event | 2,574 bytes |
| Retire event | 2,526 bytes |
| Contact file at creation | 3,889 bytes with one key or 6,417 with the pair installed |
| Self-contained identity ID at creation | 5,211 or 8,581 characters respectively |
| Standalone signature record | 3,982 bytes |
| Protocol 2 credential inside MLS | 2,613 bytes |
| Attachment descriptor | 130 bytes |
| Each Archive recipient slot | 1,168 bytes |

## What changes from the original protocol?

The [Keys.pub Protocol 1 paper](https://keys.pub/v1/) follows a public proof through publication and withdrawal. The main differences for a verifier are below.

1. [The Protocol 1 key format](https://keys.pub/docs/specs/keys.html) uses a Bech32 identifier containing the public key. `kex` identifies Ed25519 signing material also convertible for X25519 encryption. `kbx` is encryption-only. A verifier with a `kex` ID already has the verification key.
2. A [user proof](https://keys.pub/docs/specs/user.html) signs the key, name and service for posting elsewhere. A second signature on the chain binds those details to a sequence number and URL. The client [checks the posted message](../../user/user.go) against the claim. A missing post removes evidence of control. Revocation changes the chain itself.
3. Each [sigchain](https://keys.pub/docs/specs/sigchain.html) starts at 1, omits the first predecessor and links subsequent statements with SHA-256 of the previous signed serialization. [The Go code](../../sigchain.go) checks the key, order and link and tracks revocations by sequence. The [directory](https://keys.pub/docs/webapi/sigchain.html) stores JSON by key and sequence.
4. [The serializer](../../statement.go) signs ordered, compact JSON with an empty `.sig` value. It then inserts a padded Base64 signature. The [published verification recipe](https://keys.pub/docs/specs/sigchain.html#verifying-the-signature) removes 88 bytes at `[9:97]`. The Go reader extracts those bytes, **decodes JSON to find the signer**, checks the extracted signature against the field, then reserializes, compares and verifies. The comparison protects the exact serialization. The body decoder still runs before authentication.

**One ID as capabilities grow.** ML-DSA-44 and X-Wing have no specified public conversion. The [owner fingerprint and the working epoch](history.md#what-a-fingerprint-identifies) identify different things. One identifies the owner. The other identifies the signed event that authorized the current signer. A user who wants the owner offline from the outset can create the identity with a working pair. The full form carries the signed keys. The stable 48-byte digest identifies the owner across rotations. Publishing a common private seed would expose the secrets. A central lookup service would add availability and trust requirements.

**One signature per claim.** A [salted commitment](claims.md#signed-commitment) binds the account and exact post to a single signed event. Each post discloses just its own opening. The same contact reader checks it offline. A recipient can apply a signed withdrawal without knowing the account name or contacting any site.

**Authentication order.** Protocol 2 records start with a fixed-width ID and version. Check the original signed bytes before decoding the body. A supplied public key is a candidate until it matches a pin or is independently verified. MLS uses its own bounded decoder and authenticates events before releasing content.

**Freshness.** The signed history detects changes to the verified prefix, gaps and conflicts a recipient actually sees. It supplies no proof of the latest state. For a sensitive exchange compare directly again. There is no automatic recovery from a stolen owner key or automatic distribution of revocations.

**Forward secrecy.** MLS advances sender keys with each message. Recovery after temporary exposure depends on fresh key contributions and erasure. An unconsumed initial package, retained earlier MLS state or a pending attachment key can expose a transfer. The app cannot prevent recipients from keeping plaintext.

## Release gates

Require [migration rehearsals](transitions.md#required-rehearsal-before-release), independent security review, a second history implementation, two interoperable MLS providers, provider validation, fuzzing, key custody and restore drills, peer partition tests and a reviewed erasure design. Test the [application's commit rule](groups.md#choosing-one-successor) and [same-group recovery](reconnect.md) independently of the cryptographic provider. Test public adapters against approved disposable accounts, including visibility changes, redirects, truncation, rate limits and account reassignment. Track NIST errata and draft changes before release. The [cross-language fixtures](conformance/README.md) alone cannot validate the composition or establish production readiness.
