# One key and one sigchain

**Keys.pub Protocol 2 · Identity 02 (I2) · design draft.** Alice creates one signing key. Its first signature starts one history. Anyone with her public contact can verify the chain and a document offline. The reader needs neither a private key nor an account. Enrollment, public claims, introductions, durable decryption keys and conversations are optional.

## Start with one key

1. Generate an independent ML-DSA-65 owner key. Let R be its raw 1,952-byte public key. Retain a protected copy of the secret if recovery matters. Compute I below.
2. Start with sequence 0 and previous head I. Sign exactly one empty Create at sequence 1. Commit it to the [owner journal](devices.md#one-writer) before sharing. Its head, G₀, names the initial document authority.
3. Export the [5,418-byte contact](#contact-exchange). To sign a [document](messages.md#signed-content), use R's signing key and G₀. The document signature is separate. It appends nothing to the chain.
4. Bob checks the signature and contact. He compares the complete [checkpoint](#comparing-checkpoints) with Alice over an independent channel before attaching a personal label. A valid key and a current connection to a person are different facts.

No setup wizard has to issue a second key. A single key can also manage [public claims](claims.md), [introductions](introductions.md) and retirement. Losing the only copy ends control. Suspecting a copy was stolen requires [independent replacement](transitions.md#replacing-an-identity). A local backup does not resolve competing control.

### Add capabilities deliberately

| Action | Authority | Effect on the history |
| --- | --- | --- |
| Sign a document or the contents of an Archive | Owner until the first device grant, then an active device with document rights | None |
| Claim an account, introduce someone, withdraw either, grant or withdraw keys, retire | Owner only | One event per operation |
| Start chatting on this Mac | Owner grants the Mac chat permission once. Its own signer certifies a fresh leaf for each conversation. | One device grant if needed, then no public chat activity |
| Receive a portable encrypted file | Owner authorizes a separate durable Archive public key | One grant per key |
| Admit a device to one chat, send or remove a leaf | [Conversation rules](groups.md) | None |

The first device grant **permanently ends** owner document signing, even if that grant is chat-only or every device is later revoked. Offer both rights by default on the first everyday device and require confirmation of the exact choice. This keeps a direct owner signing path out of a protected setup. A standalone Archive grant, claim or introduction never changes document authority. Never pass the owner to MLS.

## Binary conventions

All integers are unsigned big-endian. In layouts, two hex digits denote an octet, `[n]` an exact octet count, `||` concatenation and `0^n` n zero octets. Use checked arithmetic, length bounds before allocation, exact consumption and immutable inputs. H returns **all 48 bytes** of SHA-384. D is ASCII `keys.pub/2/`, the exact ASCII label, then one NUL. The family prefix stays fixed. Version octets in each authenticated input select [independent formats](transitions.md#format-registry). No draft-01 decoder or fallback is defined.

```
I = H(D("identity") || 02 || R)
K = H(D("signer")   || 02 || signingPublicKey[1952])
```

I identifies an owner. K selects an individual ML-DSA-65 signer, including the owner when signing a document. The same key produces distinct I and K. Keep both distinct from a grant reference (the event head), a history checkpoint (sequence and head), an Archive key and an MLS epoch. Treat a collision between different candidate keys as ambiguous and stop. Pin the actual bytes as well as the digest. A new owner key or identity format creates a different identity. Device and Archive changes preserve I.

Encode I and K as exactly **88 lowercase [Bech32m](https://github.com/bitcoin/bips/blob/master/bip-0350.mediawiki) characters**. Use `keys` for I and `ksig` for K, separator `1`, 77 data characters (8 to 5 bits, zero padding) and six checksum characters. No extra version symbol. Require the right role and canonical round trip. Reject old Bech32 checksums, uppercase, nonzero padding and truncation. A checksum catches some copying mistakes. It cannot authenticate a contact.

Use raw [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) encodings. For I2, pure ML-DSA-65 signs the exact domain and bytes with empty FIPS context and a 3,309-byte signature. Never use a prehash variant, ASN.1 wrapper or a provider default that hashes the entire input again. Use maintained providers, approved random generation with at least 192 bits of strength for both selected ML-DSA parameter sets, independent fresh key material and hedged signing with fresh randomness. Stop if required randomness fails. Published deterministic test seeds are only for fixtures. Preserve the specified internal functions of each primitive.

### Signing provider contract

For both ML-DSA-65 and the ML-DSA-44 keys used by [MLS](groups.md#cryptographic-profile), select the hedged mode in [FIPS 204 §3.4](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf#page=21) explicitly. Require fresh 32-byte signing randomness from the approved source for each **new** signature, including a resumed signing attempt. It may be generated inside the signing hardware. A retry of an already committed object never signs again. Require pure signing, the specified context and an independently verified result. Keep randomized signing separate from deterministic generation of public test vectors.

Qualify the exact adapter, version, key type and role. For a software path check that each new call consumes fresh randomness and that an injected source failure returns no signature or releasable output. For opaque hardware require documented equivalent guarantees and failure behavior. Repeat-sign a fixed test input and verify both results. Identical outputs fail qualification, different outputs alone prove little. If mode, randomness or error propagation cannot be established, disable **that signing path**. No fallback to deterministic signing. A verifier cannot infer the local randomness source from one valid signature. Keep verification rules unchanged.

## Verify before decoding

```
P     = I[48] || 02 || u64(sequence) || previous[48] || op[1] || argument
F     = P || Sign65(owner, D("history") || P)
head  = H(D("head") || P)
```

```
receive(F, expectedI, R):
    require 3415 <= len(F) <= 5368
    require F[0:48] == expectedI and F[48] == 02
    require permitted(I2) and H(D("identity") || 02 || R) == expectedI
    require exact pinned R if present
    P, signature = split_final(F, 3309)
    require Verify65(R, D("history") || P, signature)
    return authenticated(P[49:], H(D("head") || P))
```

Before verification allow only fixed routing, bounded framing, public key decoding, cryptographic checks and fixed comparisons. No sequence, predecessor, opcode, grant or opening decoder, logging of body fields or contact mutation may run. A length is no permission to select a semantic operation. Never reserialize the input for verification. Use the same bytes after verification. Signature verification establishes only the candidate key until the owner is compared.

Compare the exact authenticated prefixes P. Hedged signatures over identical P can differ. They describe one event. Hashing the signed input keeps the reference stable. Persist and retransmit the original signed bytes. If different authenticated inputs appear to share a head, stop and investigate.

## State transitions

Each event has **one owner signature**. Event references are scoped to this exact owner history. Use the full head of the issuing event for a device or Archive grant. Claims and introductions instead use a unique salted commitment, allowing private disclosure later. In the table, A denotes an Archive format octet.

| Op | Event | Complete argument | Frame bytes |
| --- | --- | --- | ---: |
| `01` | Create | empty | 3,415 |
| `02` | GrantDevice | `rights[1] \|\| devicePublic[1952]` | 5,368 |
| `03` | Retire | empty | 3,415 |
| `04` | Claim | `C[48]` | 3,463 |
| `05` | RevokeClaim | active `C[48]` | 3,463 |
| `06` | RevokeDevice | active device grant `G[48]` | 3,463 |
| `07` | GrantArchive | `A[1] \|\| custodian[48] \|\| publicKey` | 4,680 for A2 |
| `08` | RevokeArchive | active Archive grant `J[48]` | 3,463 |
| `09` | Introduce | `T[48]` | 3,463 |
| `0a` | WithdrawIntroduction | active `T[48]` | 3,463 |

Replay from the empty state. Apply the following rules in order to private state.

1. Check the signature first. Require the next sequence, exact previous head, known operation and exact argument. Create is mandatory and unique at position one. No events follow Retire. Reject extra bytes, duplicate or unknown targets, references to the future and cross-role references.
2. GrantDevice requires rights `01` for documents, `02` for chat or `03` for both. Reject R, malformed keys and reuse of any earlier device key, including revoked keys. Keep at most eight active device grants. Start permanent delegated mode with the first. A device cannot extend its rights or issue a grant. RevokeDevice ends exactly G and **all active Archive grants bound to G** in the same transition. Keep every other grant intact. An already closed grant cannot be revoked again.
3. GrantArchive requires custodian G₀ (separately held) or an active device G. G₀ remains a custody label after delegation. It never authorizes deriving a secret from the owner. Store J, A, custodian and the exact key. At most eight active grants. A is a nonzero selector. I2 reserves 1–1,904 key bytes, inferred from the enclosing length. A2 (`02`) requires 1,216 bytes and never reuses either the first 1,184 bytes or final 32 bytes of an earlier A2 key. Reject duplicate `(A, publicKey)` even after revocation. These are byte checks. Validate the [actual KEM key](messages.md#suite) before granting locally and before any cryptographic use. An unsupported or blocked Archive format is inert. Record its opaque grant and revocations without invoking its provider. It cannot authorize a recipient. RevokeArchive ends only J.
4. Keep one per-owner table keyed by the commitment. Its value is the exact kind (Claim or Introduce) and status (active or withdrawn). Issue only into an absent slot. Withdraw only an active slot of the matching kind. Retire closes every active slot. Keep closed values permanently. Authenticate a disclosure with the domain for the expected kind and require that kind in the table before parsing its opening. A historical match alone grants no current authority. No opening, peer, clock or site is needed to process the history. [Claim](claims.md#signed-commitment) and [introduction](introductions.md#private-opening) domains cannot substitute for each other.
5. After each nonterminal event require `sequence + activeDevices + activeArchiveKeys + activeClaims + activeIntroductions + 1 <= 1024`. This deliberately reserves even independent withdrawals of linked keys plus a retirement. Reject a grant before exhausting that space. Retire may occur after Create through position 1,024, closes everything and permanently stops new use. Keep the history for historical checks. Plan a fresh independently verified identity before the bound. No automatic pruning, checkpoint reset or chain rollover.

Every accepted event advances one head. A grant is stable across unrelated events. Check [revocation effects](devices.md#losing-a-device) immediately on acceptance. Keep prior authorizations as historical evidence only. A valid old credential, introduction or signature does not establish signing time.

## Contact exchange

```
record = u16(len(F)) || F
bundle = I[48] || 02 || R[1952] || record[1] || ... || record[n]
full   = Bech32m("keys", I) || "." || Base64url(bundle[48:])
```

The 2,001-byte header carries the candidate key. Require 1–1,024 records and exact EOF, at most 5,500,881 bytes including the header. Never apply the valid start of a failing import. Recompute I, check all signatures and replay the complete bundle before one atomic decision. Recheck the starting state and policy at commit. A truncated export ending on a record boundary may be a valid older history.

The short ID looks up an exact local contact. The optional full ID carries the entire public bundle. Require exactly one ASCII dot at offset 88 and 7,249–7,334,533 ASCII bytes. Use unpadded canonical [Base64url](https://www.rfc-editor.org/rfc/rfc4648#section-5), no whitespace, exact round trip and the ordinary bundle reader after prepending decoded I. Never fall back to the short form on error. A full ID changes on every event and exposes grants, activity and linkable commitments. Neither form contains secrets, grants personal trust, proves freshness or triggers network access.

The [Protocol 1 key](https://keys.pub/docs/specs/keys.html) could carry Ed25519 public material convertible for X25519. Here the small digest cannot recover a 1,952-byte owner public key or independent device and hybrid encryption keys. A shared seed would expose private material. Use a bundle or the full ID for offline reconstruction. One stable ID can address several purposes. Require explicit purpose and key selection for each operation.

## Comparing checkpoints

Compare the identity format, entire I, sequence in decimal and entire head (64 unpadded Base64url characters) against the owner's current trusted display in person or over an independently authenticated channel. Check the same full R if available. A scan of a code from the original file is not independent. On explicit confirmation, pin R, I and the authenticated history. Keep the **latest observed** checkpoint, **last directly compared** checkpoint and **approved grants** as separate facts. Default to approving only the relevant explicitly reviewed grants at comparison. A later grant requires its own review against a fresh owner comparison for personal use. A [group review](groups.md#who-may-send) stays local to that group.

| Incoming history | Decision |
| --- | --- |
| Invalid or unrelated | Reject without changing the saved pin. |
| Same authenticated prefixes | Idempotent, including a different valid signature over identical P. |
| Strict prefix | Stale. Keep the longer observed state and all withdrawals. |
| Valid extension | Advance the observation, apply every closure and the permanent end of direct signing immediately. Retain approvals of unaffected grants. Mark new grants unreviewed. No event grants personal approval. |
| Retirement | Stop all new use even if preceding grants were never reviewed. Preserve a tombstone. |
| Different valid P at the same position for the same pinned key | Preserve both, freeze this identity even if one branch retires it. Never choose by length or time. |

A comparison in progress is invalidated by a change to its inputs. Recheck affected operations and cancel obsolete approvals. A new grant for a different device does not expel a current one. A public claim, third-party introduction, group invitation or restored backup cannot overwrite a pin, erase a conflict or approve a new key.

A peer may withhold updates forever. Show the exact source and checkpoint behind a decision, including a stale result. Ask for fresh comparison when the risk warrants it. The protocol requires no common directory, witnesses, automatic lookups or periodic check-in. For loss or conflicting authority follow [device recovery](devices.md#losing-a-device) and [independent replacement](transitions.md#replacing-an-identity).
