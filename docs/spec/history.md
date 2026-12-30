# One key and one sigchain

**Keys.pub Protocol 2 · Identity 03 (I3) · design draft.** Alice creates one signing key. Its first signature starts one history. Anyone with her public contact can verify the chain and a document offline. The reader needs neither a private key nor an account. Enrollment, public claims, introductions, durable decryption keys and conversations are optional.

## Start with one key

1. Generate an independent ML-DSA-65 owner key. Let R be its raw 1,952-byte public key. Retain a protected copy of the secret if recovery matters. Compute I below.
2. Start with sequence 0 and previous head I. Sign exactly one Create at sequence 1 with empty argument and eight random padding slots. Commit it to the [owner journal](devices.md#one-writer) before sharing. Its head, G₀, names the owner’s document authority.
3. Export the [5,834-byte contact](#contact-exchange). To sign a [document](messages.md#signed-content), use R's signing key and G₀. The document signature is separate. It appends nothing to the chain.
4. Bob checks the signature and contact. He compares the complete [checkpoint](#comparing-checkpoints) with Alice over an independent channel before attaching a personal label. A valid key and a current connection to a person are different facts.

No setup wizard has to issue a second key. A single key can also manage [public claims](claims.md), [introductions](introductions.md) and retirement. Losing the only copy ends control. Suspecting a copy was stolen requires [independent replacement](transitions.md#replacing-an-identity). A local backup does not resolve competing control.

### Add capabilities deliberately

| Action | Who authorizes it | Public events |
| --- | --- | --- |
| Sign a document or Archive | The owner, or an approved private document signer | None |
| Claim an account, introduce someone, withdraw either, retire | Owner | One each |
| Allow a Mac to sign or chat, or remove it | Owner signs the [registry](#padded-device-registry) and issues each new [certificate](devices.md#private-permissions) privately | One event can carry several changes |
| Receive portable encrypted files | Owner privately authorizes an independent Archive key | None |
| Admit or remove an endpoint, send a message | [Conversation rules](groups.md) | None |

The owner can keep signing documents with G₀ until retirement. Enrollment cannot silently change the meaning of an identical public contact. A protected owner can disable routine document signing locally. Never fall back to the owner when a device is unavailable, ineligible or withdrawn. Never give the owner key to MLS.

## Binary conventions

All integers are unsigned big-endian. In layouts, two hex digits denote an octet, `[n]` an exact octet count, `||` concatenation and `0^n` n zero octets. Use checked arithmetic, length bounds before allocation, exact consumption and immutable inputs. H returns **all 48 bytes** of SHA-384. D is ASCII `keys.pub/2/`, the exact ASCII label, then one NUL. The family prefix stays fixed. Version octets in each authenticated input select [independent formats](transitions.md#format-registry). Reject earlier identity layouts, including 02. No fallback is defined.

```
I = H(D("identity") || 03 || R)
K = H(D("signer")   || 03 || signingPublicKey[1952])
```

I identifies an owner. K selects one ML-DSA-65 signer. Even R has a different K and I. Distinguish these from a public head, a [private permission reference](devices.md#private-permissions), an Archive key and an MLS epoch. Pin the actual bytes. Stop on conflicting inputs with the same digest. Changing R or the identity format creates a new identity. Changing enrolled devices preserves I and advances the signed checkpoint. An independent Archive permission alone changes neither.

Encode I and K as exactly **88 lowercase [Bech32m](https://github.com/bitcoin/bips/blob/master/bip-0350.mediawiki) characters**. Use `keys` for I and `ksig` for K, separator `1`, 77 data characters (8 to 5 bits, zero padding) and six checksum characters. No extra version symbol. Require the right role and canonical round trip. Reject old Bech32 checksums, uppercase, nonzero padding and truncation. A checksum catches some copying mistakes. It cannot authenticate a contact.

Use raw [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) encodings. For I3, pure ML-DSA-65 signs the exact domain and bytes with empty FIPS context and a 3,309-byte signature. Never use a prehash variant, ASN.1 wrapper or a provider default that hashes the entire input again. Use maintained providers, approved random generation with at least 192 bits of strength for both selected ML-DSA parameter sets, independent fresh key material and hedged signing with fresh randomness. Stop if required randomness fails. Published deterministic test seeds are only for fixtures. Preserve the specified internal functions of each primitive.

### Signing provider contract

For both ML-DSA-65 and the ML-DSA-44 keys used by [MLS](groups.md#cryptographic-profile), select the hedged mode in [FIPS 204 §3.4](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf#page=21) explicitly. Require fresh 32-byte signing randomness from the approved source for each **new** signature, including a resumed signing attempt. It may be generated inside the signing hardware. A retry of an already committed object never signs again. Require pure signing, the specified context and an independently verified result. Keep randomized signing separate from deterministic generation of public test vectors.

Qualify the exact adapter, version, key type and role. For a software path check that each new call consumes fresh randomness and that an injected source failure returns no signature or releasable output. For opaque hardware require documented equivalent guarantees and failure behavior. Repeat-sign a fixed test input and verify both results. Identical outputs fail qualification, different outputs alone prove little. If mode, randomness or error propagation cannot be established, disable **that signing path**. No fallback to deterministic signing. A verifier cannot infer the local randomness source from one valid signature. Keep verification rules unchanged.

## Verify before decoding

```
context = I[48] || 03 || u64(sequence) || previous[48]
P       = context || op[1] || argument || registry[416]
F       = P || Sign65(owner, D("history") || P)
head    = H(D("head") || P)
```

```
receive(F, expectedI, R):
    require len(F) in {3831, 3879}
    require F[0:48] == expectedI and F[48] == 03
    require permitted(I3) and H(D("identity") || 03 || R) == expectedI
    require exact pinned R if present
    P, signature = split_final(F, 3309)
    require Verify65(R, D("history") || P, signature)
    return authenticated(P[49:], H(D("head") || P))
```

Here F is **one small event**, never a whole contact, document or file. The two allowed sizes are exact. The signature position is relative to this event only. [Large documents start with their signed header](messages.md#verify-the-header-first). A [network upload](delivery.md) also needs a separate admission decision.

Before verification allow only fixed routing, bounded framing, public key decoding, cryptographic checks and fixed comparisons. No sequence, predecessor, opcode, registry or opening decoder, logging of body fields or contact mutation may run. A length is no permission to select a semantic operation. Never reserialize the input for verification. Use the same bytes after verification. Signature verification establishes only the candidate key until the owner is compared.

Compare the exact authenticated prefixes P. Hedged signatures over identical P can differ. They describe one event. Hashing the signed input keeps the reference stable. Persist and retransmit the original signed bytes. If different authenticated inputs appear to share a head, stop and investigate.

## Padded device registry

Every event, including Create, Retire, claims and introductions, carries **one 416-byte snapshot**. It describes the device grants authorized immediately after that event. The signature and head cover every byte. A reader with no device certificates can check the history. A reader with just one can [check that device](devices.md#checking-one-device) through every change. No separate log, membership proof service or periodically refreshed certificate is needed.

```
context   = I[48] || 03 || u64(sequence) || previous[48]       // 105 bytes
tag(G,V)  = HMAC-SHA-384(key = V, data = D("device-slot") || context || N || G)
registry  = N[32] || slot[0][48] || ... || slot[7][48]
```

1. Starting from the protected [writer state](devices.md#one-writer), apply the confirmed additions and removals to the complete previous set. Include only enrolled Device grants, at most eight. Never count G₀, Archive keys, MLS leaves, routes or hardware copies. Create normally starts empty. [Pre-paired grants](devices.md#enroll-one-device) are permitted. Retire has none. Neither an absent certificate on a reader nor lost writer state authorizes resetting the set.
2. Each grant has its own fresh secret V and reference G from its [private certificate](devices.md#private-permissions). Generate an independent random N for this event. Compute one full 48-byte tag for each active grant, **including every survivor**. Use HMAC with SHA-384 as a pseudorandom function, without truncation, as in [RFC 4868 §2.6](https://www.rfc-editor.org/rfc/rfc4868.html#section-2.6). The public G, N and context alone never suffice. No tag key is shared across grants. There is no circular hash of the event being signed.
3. Fill the remaining positions with independent uniform 48-byte random strings. Use the approved random source for V, N and padding. Never derive padding from public input. Sort **all eight** values together in strictly increasing unsigned bytewise lexicographic order. This gives each fresh tag an unpredictable position without a persistent index or second shuffle. Include no marker, count, mask or variable-length field. Stop on entropy failure, a collision, any repeated N or any repeated 48-byte slot in this history, including accidental matches for known inactive grants. Never recycle a previous snapshot. The owner checks every active or pending grant against the result and checks for unintended matches with retained closed grants.
4. After verifying each event, require the exact argument and suffix lengths, strict ordering and uniqueness above. Maintain separate history-wide sets of nonces and slot values, at most 1,024 and 8,192 entries. These public checks require no secret. A public reader cannot verify random generation, which entries are padding or whether the owner included every intended grant. A holder of a certificate checks that grant separately. Never turn malformed or incomplete input into evidence of removal.

**What stays private.** For an honest writer, fixed capacity, independent padding and fresh pseudorandom values conceal occupancy and continuity from a reader without the relevant secrets, assuming the PRF and randomness properties. No key, G, V, device name, type, right or stable device label appears in the registry. This is a proposed construction. [RFC 9901 §10.4](https://www.rfc-editor.org/rfc/rfc9901.html#section-10.4) discusses related count leakage and decoy digests in a different format. It does not standardize this registry.

**What remains visible.** The limit of eight, owner, public event kinds, sequence, frequency and observed publication times remain visible. A standalone Update signals activity. Batching, carrying changes on other events or a no-change Update can obscure its cause. There is no cover schedule and urgent removals must not wait. A disclosed certificate lets its holder recognize that grant in *past and future* snapshots, including its first and last appearances. Sharing or pooling disclosures can reveal a lower bound or the entire set. Endpoints, groups, traffic analysis, other public statements and a dishonest writer can reveal more.

## State transitions

Each event has **one owner signature**. These seven operations are exhaustive. Claims and introductions commit to a typed assertion with a fresh private salt. Any nonterminal event can also register or remove devices. Update has no public argument and can leave the active set unchanged. No per-device operation, Archive entry or private revision appears here.

| Op | Event | Complete argument | Frame bytes |
| --- | --- | --- | ---: |
| `01` | Create | empty | 3,831 |
| `03` | Retire | empty | 3,831 |
| `04` | Claim | `C[48]` | 3,879 |
| `05` | RevokeClaim | active `C[48]` | 3,879 |
| `09` | Introduce | `T[48]` | 3,879 |
| `0a` | WithdrawIntroduction | active `T[48]` | 3,879 |
| `0b` | Update | empty | 3,831 |

Replay into temporary state before accepting any part of a contact.

1. Check the signature first. Require the next sequence, exact previous head, known operation, exact argument and valid registry layout. Create is mandatory and unique at position one. No events follow Retire. Reject extra bytes, duplicate or unknown targets, references to the future and cross-role references.
2. Keep a table per owner keyed by commitment, with the exact kind (Claim or Introduce) and status (active or withdrawn). Issue only into an absent slot. Withdraw only an active slot of the matching kind. Keep closed values permanently. Check the [claim](claims.md#signed-commitment) or [introduction](introductions.md#private-opening) domain and exact stored kind before decoding an opening. Only an active assertion can support current reliance. Processing a history needs no site, opening or private permission.
3. Public readers require `sequence + activeClaims + activeIntroductions + 1 <= 1024` after every nonterminal event. Writers keep **eight more** positions free for individual removals regardless of occupancy. If a proposed result exceeds that tighter budget, permit only Retire, closing an open assertion or an Update removing at least one enrolled grant. Never enroll a device inside the reserve. A writer may combine removals. Public readers cannot see the set and never enforce a count-dependent rule. Plan independent replacement early.
4. Retire at positions 2 through 1,024 closes every public assertion and ends new use of R and **all** its private permissions, including those learned later. Retain the history and terminal decision. No automatic pruning, rollover or revival.

A public snapshot alone grants no device authority. A verified omission after enrollment closes that grant. A stale contact cannot undo any closure. A signature alone establishes no signing time.

## Contact exchange

```
record = u16(len(F)) || F
bundle = I[48] || 03 || R[1952] || record[1] || ... || record[n]
full   = Bech32m("keys", I) || "." || Base64url(bundle[48:])
```

The 2,001-byte header carries the candidate key. Enforce byte and work budgets before accepting a bundle. For each event read its two length bytes, reject every size except 3,831 or 3,879 and charge the signature budget before reading or verifying that frame. Check it before processing the next one. Stop on the first failure or exhausted budget. Never infer an operation from length. Require 1–1,024 records and exact EOF, at most 3,976,049 bytes including the header. Never apply the valid start of a failing import. Recompute I, check all signatures and replay the complete bundle before one atomic decision. Recheck the starting state and policy at commit. A truncated export ending on a record boundary may be a valid older history.

The short ID looks up an exact local contact. The optional full ID carries the entire public bundle. Require exactly one ASCII dot at offset 88 and 7,804–5,301,424 ASCII bytes. Use unpadded canonical [Base64url](https://www.rfc-editor.org/rfc/rfc4648#section-5), no whitespace, exact round trip and the ordinary bundle reader after prepending decoded I. Never fall back to the short form on error. A full ID changes on each public event. It exposes the event kinds, order and linkable commitments. Its fixed registry has the [privacy limits above](#padded-device-registry). Neither form contains secrets, grants personal trust, proves freshness or triggers network access.

The [Protocol 1 key](https://keys.pub/docs/specs/keys.html) could carry Ed25519 public material convertible for X25519. Here the small digest cannot recover a 1,952-byte owner public key or independent device and hybrid encryption keys. A shared seed would expose private material. Use a bundle or the full ID for offline reconstruction. One stable ID can address several purposes. Require explicit purpose and key selection for each operation.

**Sending fewer bytes.** On an existing authenticated exchange, peers with the exact same checked prefix may transfer just its missing, original length-prefixed records. Agree the complete start and requested end checkpoints first. Bound the combined length, reconstruct the ordinary bundle and replay through that exact end. Reject gaps, extra records, stale starts and mismatches atomically. Use full contacts on first use or disagreement. No new import format or way to skip checks. Process every intervening snapshot. Even a match on every public byte cannot establish the absence of [private withdrawals](devices.md#sharing-and-checking-permissions).

## Comparing checkpoints

Compare the identity format, entire I, sequence in decimal and entire head (64 unpadded Base64url characters) against the owner's current trusted display in person or over an independently authenticated channel. Check the same full R if available. A scan of a code from the original file is not independent. On explicit confirmation, pin R, I and the authenticated history. Keep the **latest observed** and **last directly compared** checkpoints separate from [approval for an individual key](devices.md#sharing-and-checking-permissions).

| Incoming history | Decision |
| --- | --- |
| Invalid or unrelated | Reject without changing the saved pin. |
| Same authenticated prefixes | Idempotent, including a different valid signature over identical P. |
| Strict prefix | Stale. Keep the longer observed state and all withdrawals. |
| Valid extension | Advance the observation and apply every closure immediately. Recheck pending work. No public event grants personal approval. |
| Retirement | Stop all new use. Preserve the terminal decision. |
| Different valid P at the same position for the same pinned key | Preserve both, freeze this identity even if one branch retires it. Never choose by length or time. |

If comparison inputs change, start the affected review again. No public claim, third-party introduction, group invitation or restored backup can overwrite a pin, hide a conflict or approve an endpoint.

A peer may withhold updates forever. Show the exact source and checkpoint behind a decision, including a stale result. Ask for fresh comparison when the risk warrants it. The protocol requires no common directory, witnesses, automatic lookups or periodic check-in. For loss or conflicting authority follow [device recovery](devices.md#losing-a-device) and [independent replacement](transitions.md#replacing-an-identity).
