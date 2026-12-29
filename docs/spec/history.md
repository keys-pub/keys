# Keys.pub Protocol 2 · identity history

Alice hands Bob a contact file or a [self-contained ID](#one-id-for-both-roles). Bob verifies the history on his Mac and compares its details with Alice. Later she can give him a new copy to add or rotate working keys, publish or revoke a [site claim](claims.md), or retire the identity. A valid copy proves what the owner signed. It cannot prove that no later copy exists.

**Binary conventions.** Unsigned integers are big-endian. Single octets in layouts are hexadecimal. `||` concatenates bytes. `H` returns all 48 bytes of SHA-384. `D(label)` is ASCII `keys.pub/`, the exact case-sensitive ASCII label and one NUL. Use checked arithmetic and enforce bounds while reading. [Local policy](transitions.md#local-policy) applies before starting work and at release.

## 1. Identity and authority

### Start with one key

Generate one ML-DSA-44 **owner key**. Start one sigchain with a signed Create carrying an empty argument. This is a complete identity. It can sign documents, publish and revoke [claims](claims.md), export a verifiable contact and retire. A reader needs only public data to verify any of these. At creation there is no second chain, encryption key, directory, clock check or chat state to set up. When a user starts or joins a chat, the same identity can [authorize a fresh MLS leaf](groups.md#from-one-key-to-a-group).

Replay the entire accepted history to determine the **active signer**. The same rule selects the signer of a standalone document and the issuer of a private chat credential. An MLS leaf always has its own fresh keys.

| State | History events | Documents and leaf credentials | Signed Archive | Receive Archive |
| --- | --- | --- | --- | --- |
| One key | Owner | Owner | Unavailable | Unavailable |
| Working pair installed | Owner | Current content signer | Current content signer | Current Archive key |
| Retired | None | None | Unavailable | Unavailable |

Before delegation the owner signs only three typed inputs. Use `D("history")` for events, `D("content")` for [documents](messages.md#signed-content) in mode `00`, and `D("mls-leaf")` for [leaf credentials](groups.md#device-credentials). Require explicit local authorization for each owner operation. Never expose a generic owner signing interface, transfer approval between purposes or use the owner as an MLS leaf. An invitation, document or site cannot cause silent signing. Unlocking the sole key exposes authority over the entire identity if the device is compromised.

### Start a conversation

At creation the owner can already certify a new local leaf signing key. This credential travels with MLS. Neither the credential nor the conversation appears on the public sigchain. MLS generates and evolves the actual encryption keys. Opening another conversation creates fresh group secrets, while the contact file stays the same. No Archive key is needed for chat or [sending an attachment](messages.md#mls-attachments).

### Add working keys

To separate everyday signing from identity control or receive [portable archives](messages.md#archive-envelope), generate a distinct ML-DSA-44 content signer and a 1,216-byte [X-Wing Archive public key](messages.md#suite) with independent secrets. Append one installation with both public keys. Use `02` by default. Only a trusted continuing device can use `06` to [preserve existing conversations](groups.md#rotating-on-the-same-device). The ID, owner and earlier claims stay in place. Compare the new checkpoint before using the pair. A user who needs separation immediately can include the pair in Create instead.

From the first installation onward the owner signs only history. Keep the owner secret separately protected and optionally offline. A missing working secret, old export or restored backup never enables direct signing again. Installing keys reduces future owner exposure. It cannot repair an owner compromise. Never convert a signing key into an encryption key or derive another key from its seed.

```
R = ownerPublicKey[1312]
I = H(D("identity") || 01 || R)
K = H(D("signer") || signingPublicKey[1312])
```

`I` identifies the owner across working-key changes. `K` selects an individual signer. For direct signing use `K` computed from R. It remains distinct from I. Present I as the contact ID. Use separate types for these 48-byte values, verify with the exact canonical public key and enforce the role. An owner-key change always creates a new identity.

Encode both IDs as exactly **88 lowercase [Bech32m](https://github.com/bitcoin/bips/blob/master/bip-0350.mediawiki) characters**. Use the prefix `keys` for I and `ksig` for K, then `1`, 77 data characters and six checksum characters. Convert 8 to 5 bits with zero padding, without any additional version symbol. Require the expected role and an exact canonical round trip. Reject other lengths, nonzero padding, case variants and the original Bech32 checksum. Never truncate an ID.

For every ML-DSA-44 role require an approved random bit generator providing at least 192 bits of security strength for a fresh 32-byte seed. [FIPS 204 §3.6.1](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf) requires this for category 2. Seed length alone does not establish generator strength. Use maintained providers, canonical encodings, pure ML-DSA-44 with empty context and fresh hedged signing randomness. Stop if required randomness is unavailable. Sign the exact domain and record bytes. No prehash variant, algorithm negotiation or fallback. MLS retains its standard labeled inputs.

### What a fingerprint identifies

Use the existing digests for three distinct questions. Never substitute one for another.

| Question | Compare | When it changes |
| --- | --- | --- |
| Is this the same owner? | I and the exact R under this profile | A new owner key or profile means a new identity. |
| Is the same signer authorized? | The head of Create or the latest later key installation, called the **working epoch** | First installation after a one-key start and each rotation change it and the individual signer ID K. |
| Do we have the same history? | Sequence, current head and authenticated prefixes | Every event, including a claim or withdrawal, advances the head. |

The empty-argument Create authorizes R for standalone signing and leaf certification. When installing a pair the owner signs I and the exact working keys together. The working epoch fingerprints the **signed prefix** P defined below. Hash P after signature verification, excluding the signature itself. Compare the full 48 bytes and display them as 64 unpadded Base64url characters when requested. A stored signature could itself be hashed, but [hedged ML-DSA](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf) (§3.4) can give different signatures for identical P. Relying on a particular signature would require preserving and distributing that exact copy. Verification still needs the public key and message.

Creating a new identity at every rotation would also work as a policy for immutable key pairs. It would require fresh contact bindings, claims and group membership decisions for routine maintenance. Keep I stable instead. A rotation blocks old keys and needs a new comparison. Changing the owner or profile requires [independent replacement](transitions.md#replacing-an-identity). If control is disputed, freeze the old identity.

## 2. Verify before decoding

Each event carries exactly one owner signature. The first 49 bytes identify the key and profile. The last 2,420 bytes are the signature.

```
P = I[48] || 01 || u64(seq) || prev[48] || op[1] || arg
F = P || ML-DSA-44.Sign(ownerSecret, D("history") || P)
head = H(D("head") || P)
```

```
receive(F, I, R):
    require len(F) in {2526, 2574, 5054}
    require F[0:48] == I and F[48] == 01
    require H(D("identity") || 01 || R) == I
    require R matches the exact stored key if pinned
    (P, signature) = split off the final 2420 bytes of F
    require verify(R, D("history") || P, signature)
    return authenticated(P[49:], H(D("head") || P))
```

Before verification, allow only framing, bounded key decoding, cryptographic operations and fixed comparisons. Do not read sequence, predecessor, opcode or working keys, log claims, or change contact state. Use the same immutable bytes throughout. A new contact supplies a candidate R and I. Verification alone cannot establish whose key this is.

Compare authenticated prefixes exactly after checking every signature. Randomized signatures over the same P describe the same event. Retain the first valid encoding and retransmit the original bytes. Never reserialize a parsed body for verification.

## 3. State transitions and recovery

| Opcode | Meaning | Entire argument | Frame bytes |
| --- | --- | --- | ---: |
| `01` | Create with one key | Empty | 2,526 |
| `01` | Create with working keys | Content public key (1,312 bytes), then Archive public key (1,216 bytes) | 5,054 |
| `02` | Install or rotate | Both fresh working keys, same layout. End any old device authorization. | 5,054 |
| `03` | Retire | Empty | 2,526 |
| `04` | Claim | Fresh 48-byte [commitment C](claims.md#signed-commitment) | 2,574 |
| `05` | RevokeClaim | The 48-byte C of an active Claim in this history | 2,574 |
| `06` | RotateInPlace | Both fresh working keys, same layout. Permit a checked MLS credential change on the same trusted device. | 5,054 |

1. Start at sequence zero with `head = I` and no working keys. Require exactly the next sequence and the full previous head. Only Create can start a chain. Create cannot recur. Reject unknown operations, wrong lengths and all trailing data.
2. Empty-argument Create starts direct signing. A nonempty Create, `02` or `06` installs both working keys atomically. Either `02` or `06` may be the first installation after a one-key Create. Neither `02` nor `06` can have an empty argument. At each installation validate key encodings and [KEM inputs](messages.md#suite). Reject reuse of the owner key, any earlier content key or either component of an earlier Archive key. For either Create or a subsequent installation set the [working epoch](#what-a-fingerprint-identifies) to that event's head. Keep old public keys for historical verification.
3. After Create, Claim adds a never-before-used C to the active set. RevokeClaim moves exactly one active C into the permanently revoked set. Reject unknown, repeated, forward or cross-identity revocations and reuse of any C within this history. Compare all 48 bytes. Neither event needs a disclosure or a network check. Both advance the history head. Neither changes the working epoch, keys, membership or existing approval of those keys. Rotation preserves claim state.
4. After every nonterminal event require `sequence + activeClaimCount <= 1023`. This reserves a RevokeClaim for every outstanding claim and one Retire. Use checked arithmetic. Retire can occur at any time after Create through position 1,024, closes all claims and permanently ends new use. Reject every subsequent event. Plan a new identity before exhausting space.
5. The first installation after a one-key start ends owner document signing and leaf certification. On any installation, rotation or retirement invalidate pending signatures, superseded credentials, unused KeyPackages, invitations, send approvals and pending transfers. Stop sends to the old leaf. Only a planned rotation on the same trusted device can use the [limited MLS handoff](groups.md#rotating-on-the-same-device). Older signed data may remain valid historically. Rotation cannot recall a file or erase another person's copy.

**Choose the rotation explicitly.** A one-key identity may already belong to conversations. The first `02` ends those leaf authorizations just like a later replacement. Use `06` only for planned maintenance on a trusted device with continuous custody, live MLS state and a reliable journal. The signed opcode permits a credential change within an existing conversation. It never proves device integrity or grants the new keys personal approval. Use `02` for a new device, loss, suspected working-key or device exposure, a restore, or doubt about continuity. This is the safe default. No later `06` can bridge a `02` for a leaf predating it. Either rotation changes the working fingerprint, preserves the owner ID and leaves public claims in force. Owner compromise requires independent replacement.

**Writing.** Use one active owner history writer. Before signing a document or leaf credential with the owner, verify the live one-key state against this journal and recheck it before release. Neither operation appends an event. For every key installation, verify new key correspondence and test an Archive round trip on the working device. Compare the proposed public keys with its trusted display on the signing device. For claims follow the [publication and withdrawal rules](claims.md). Review the exact operation before signing. Persist the predecessor and proposed prefix before signing. Commit the signed frame, any new keys and the new checkpoint durably before exporting. After interruption recover that exact operation. Never authorize competing successors or resume an old writer from an uncertain backup. For offline custody, carry only public inputs and the signed result between devices. Verify the full previous history against the owner's journal on the signing device.

### Loss or theft

- **Sole signing key exposed.** This is owner compromise. Adding a pair cannot evict another holder of the owner secret.
- **Working secret exposed.** With a safe owner key and reliable journal, use Rotate (`02`) on a clean device. Distribute the update directly and notify affected contacts independently. Recipients may keep using the old keys until they learn of the change.
- **Owner key lost.** Restore only from a protected backup when exclusive custody and the latest writer state can be established. Otherwise create a fresh identity and [verify it again](transitions.md#replacing-an-identity). An encrypted backup of a private key is another copy of its authority.
- **Owner key possibly compromised or history forked.** Freeze that identity. A holder of the owner key can sign apparently valid replacements or retirement. No event from that key can settle the dispute. Independently establish a new identity. Keep any deliberately retained Archive secrets for decryption only.

## 4. Contact exchange

Exchange a complete portable bundle by direct copy or a user-selected channel. Each record length covers F alone. The fixed header lets a reader select one installed profile and compare the entire owner key before replay.

```
bundle = I[48] || 01 || R[1312] || record[1] || ... || record[n]
record = u16(len(F)) || F
```

The header is 1,361 bytes. Require 1–1,024 records, at most 5,176,177 bytes including the header, and exact EOF. Recompute I, check every frame against the header and replay the entire history on a private copy. Do not apply a valid prefix of an invalid import. Apply a decision only if the saved state still matches the starting snapshot.

### One ID for both roles

Use **one identity** for signing, verification and, once enabled, Archive encryption. There are two ways to carry it.

- **Short ID.** The canonical 88-character `keys1…` is a stable local lookup key. Require a matching validated contact. If absent, ask for its public data. Never derive keys from the digest, silently query a directory or substitute a same-named contact.
- **Self-contained ID.** Append one ASCII dot and unpadded [Base64url](https://www.rfc-editor.org/rfc/rfc4648#section-5) of the entire bundle after the initial 48-byte I. Decode the short part to I, prepend its binary bytes to the decoded suffix, then run the ordinary bundle reader. This recovers the owner public key and, if installed, both working public keys offline. A one-key contact is 3,889 bytes or 5,211 characters at creation. Starting with the pair costs 6,417 bytes or 8,581 characters.

```
full = Bech32m("keys", I) || "." || Base64url(01 || R || record[1] || ... || record[n])
```

The checksum covers the short ID. The owner signatures authenticate the history. Require exactly one dot at byte offset 88, the identity role, 5,211–6,901,595 ASCII bytes total, canonical round trip and exact end. No padding, whitespace, ellipses or alternate alphabets. A malformed full form must never fall back to its short prefix. The full form changes on **every** event. A suffix ending at an earlier complete record may be a valid older export. Handle it by the same prefix rules as a file. Store and compare identities by profile, I and exact R. Compare histories by authenticated prefixes, never text equality. A valid earlier full form cannot prove freshness.

For new use require the latest locally authorized, live, undisputed epoch. Select its signer as specified [above](#start-with-one-key). Encrypting an Archive requires an installed Archive public key. MLS relies on its own KeyPackages and leaves. Report a missing capability without changing the identity or silently creating a package. Signing or opening also requires the appropriate **local private key**. Historical verification uses the exact authorized epoch in the [signed record](messages.md#signed-content). A `ksig1…` identifies one signer only. Neither a site observation nor an imported full ID grants personal trust, an MLS leaf or a one-time invitation.

The [old EdX25519 format](https://keys.pub/docs/specs/keys.html) contained Ed25519 public material convertible to X25519. The selected [ML-DSA-44](https://www.rfc-editor.org/rfc/rfc9881.html#section-4) and [X-Wing](https://www.ietf.org/archive/id/draft-ietf-hpke-pq-05.html#section-4) formats define independent public keys of 1,312 and 1,216 bytes. There is no corresponding public conversion in this suite. Publishing a private generation seed would give recipients the private keys. Keep roles independent. Binding both keys to an owner also allows rotation without changing I.

### Comparing checkpoints

**First contact.** Compare the profile, complete ID, sequence and full head with the owner's current trusted display in person or over an independently authenticated channel. For wire profile `01`, display the sequence in decimal and the head in 64 unpadded [Base64url](https://www.rfc-editor.org/rfc/rfc4648#section-5) characters. A comparison of the file with itself proves nothing. The same ID may identify an older working generation. Require a live history for new use. A retirement is historical only. Confirm explicitly, then save the exact key, authenticated history and checkpoint. Labels are local and confer no authority.

| Incoming history for a saved contact | Local decision |
| --- | --- |
| Invalid or unrelated | Reject. Do not let arbitrary input disable the contact or replace the pin. |
| Identical authenticated prefixes | No change, even if signature bytes differ. |
| Strict prefix of the saved history | Stale. Preserve the saved state. |
| Verified extension containing only Claim or RevokeClaim | Advance the observed head and apply the claim decisions. Preserve the prior personal or group approval of the unchanged working epoch. Never grant missing approval or clear a pending rotation. |
| Verified extension installing the first pair or any rotation, even followed by claims | Record the new head and block superseded keys immediately. Compare the latest checkpoint with the owner before using the replacement. |
| Verified extension ending in retirement | Keep a permanent retirement record and stop new use, even if an intermediate rotation was never confirmed. |
| Different valid prefixes at the same position under the pinned owner | Preserve both histories and freeze the identity. A longer branch cannot resolve a conflict. |

Retirement takes precedence over rotation on a valid extension. A conflict takes precedence over either. Track the latest verified history, last personally compared checkpoint and its approved working epoch separately. Every extension invalidates a pending comparison against an earlier head. Show the sequence and head of **each** observation with its source. An advanced history is never a new personal comparison. A peer may withhold a later rotation, revocation, retirement or conflicting branch indefinitely. Ask the owner to compare again when freshness matters. Do not send automatic lookups or announce a global verification state.

## 5. Version lifecycle

Version `01` identifies this entire draft profile, including both Create lengths, claim operations and rotation intents. It is still under design. Earlier draft readers can reject these forms. A signing-only reader must account for every event, including the end of direct signing. If it cannot validate the entire history it must decline attribution and new use. It may still report a standalone mathematical signature result. After the profile is frozen for release a change to cryptographic inputs, encodings or acceptance rules requires a new reviewed profile. Reject unsupported record versions and domains without probing alternate formats. [Migration](transitions.md) uses independent contact comparison. Never rewrite history or automatically repin a contact.

See the [examples and rejection tests](conformance/README.md).
