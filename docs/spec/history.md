# Keys Protocol 1 · identity history

**Draft wire profile.** This chapter covers public history. See the [design review](README.md) for assumptions, [witnesses](witnesses.md) for freshness and [messages](messages.md) for delivery. All numeric fields are unsigned big-endian. Octets are hexadecimal. `||` concatenates bytes. `H` always returns all 48 bytes of SHA-384. Only the identity ID `I` and signing key ID `K` use `left32`, the first 32 bytes of that binary digest. All other Keys digests, including the MLS group ID, remain 48 bytes. Random message IDs, challenges, group randomness, file keys and the seeds for ML-DSA-44 and X-Wing remain 32 bytes. `D(label)` is the ASCII bytes of `keys.pub/`, then the case-sensitive ASCII label, then one NUL. Use checked arithmetic. Enforce bounds while reading.

## 1. Identity and authority

An identity has **three independent administrative keys**. Any two can jointly authorize one history change. These are two ordinary [ML-DSA-44 signatures](https://csrc.nist.gov/pubs/fips/204/final), individually verified. There is no shared private key, reconstructed seed or new threshold cryptography. Generate the keys on separate signing devices or isolated offline environments using independent OS randomness. Never derive them from a common recovery seed or put two under the same unlock credential, device, sync or backup authority.

For **every ML-DSA-44 role**, including witnesses and MLS leaves, generate a fresh 32-byte seed with an approved random bit generator providing at least 192 bits of security strength. Keys requires this to retain category 2 under [FIPS 204 §3.6.1](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf). A generator providing 128 to less than 192 bits reduces the claim to category 1. Verify the generator and its configuration when selecting a provider. Seed length alone cannot establish its strength. Stop key generation or signing if the required randomness is unavailable.

```
R0       = pk[0] || pk[1] || pk[2]          # initial descriptor, 3,936 bytes
rootHash = H(D("identity") || 01 || R0)     # permanent 48-byte commitment
I        = left32(rootHash)                 # 32-byte identity ID
K        = left32(H(D("signer") || pk))     # 32-byte signing key ID
```

Every descriptor is exactly three canonical 1,312-byte ML-DSA-44 public keys in strictly increasing lexicographic byte order. Reject duplicate keys or key IDs. Derive K from one raw canonical public key. Use separate types for I and K. An ID selects a candidate. Always verify with the exact public key and require the correct role.

Encode each ID as exactly **63 lowercase [Bech32m](https://github.com/bitcoin/bips/blob/master/bip-0350.mediawiki) characters**. Use HRP `keys` for I and `ksig` for K, followed by `1`, 52 data characters and a six-character checksum. Convert the 32 bytes from 8 to 5 bits with zero padding and no witness version. Calculate the checksum on that encoding. Never shorten encoded text. Decode only the expected role and require an exact canonical round trip. Reject other lengths, nonzero padding, case variants and the original Bech32 checksum. Binary fields contain the 32 raw bytes.

A new reader obtains R0 separately, checks its size and order, computes `rootHash` and matches I to the requested ID. Authenticate the creation frame and require its first predecessor to equal the computed `rootHash`. A directory cannot establish ownership by choosing both I and R0. First contact requires verified account evidence or independent comparison of the complete ID. For higher assurance, compare all 48 bytes of `rootHash` independently. The fingerprint text is exactly 64 case-sensitive, unpadded Base64url characters.

Pin the full `rootHash` and R0 with the verified checkpoint. Require an exact match on subsequent reads, imports and restores. If distinct verified roots share I or distinct signing keys share K within a lookup, stop and report ambiguity. Never select by order, overwrite a pin, or merge histories. Check authorization using **only the current descriptor from verified history**. Recovery replaces that descriptor and preserves R0, `rootHash` and I.

Each working epoch authorizes an independent ML-DSA-44 content key and a 1,216-byte [X-Wing archive key](messages.md#suite). [MLS](groups.md) uses dedicated KeyPackages and separate group keys. No conversion or seed reuse across keys, roles or epochs. New identity creation requires all three administrators to confirm custody on their own devices. Test each signer and each recipient key locally before proposing it. Evidence of custody is an enrollment requirement. A remote observer can verify only the published approvals.

## 2. Verify before decoding

Use FIPS 204 **pure** ML-DSA-44, external signing and verification with empty context. The domain bytes below are part of the message. Use a maintained implementation, strict FIPS encodings, 2,420-byte signatures and fresh hedged signing randomness. No prehash variant, DER, algorithm choice or classical retry. Sign the complete domain and encoded record, even when one field is a file digest. Use distinct keys and domains for administrative, content, witness and [MLS leaf](groups.md#device-credentials) signatures. MLS uses its own labeled inputs. A valid signature in one role never grants authority in another.

```
P = I[32] || 01 || mask[1] || u64(seq) || prev[48] || op[1] || arg
F = P || sigLo[2420] || sigHi[2420]
sigX = ML-DSA-44.Sign(adminSecret[X], D("history") || P)
head = H(D("head") || P)
```

The first 34 bytes are the routing header. Bits 0, 1 and 2 of `mask` select the sorted administrator slots. Require exactly `03`, `05` or `06`. Order signatures by increasing slot. A mask is signed. It is never a license to obtain keys from an untrusted record.

```
receive(F, I, currentDescriptor):
    require 4931 <= len(F) <= 16384
    require first 32 bytes == I and next byte == 01
    (lo, hi) = selectTwo(currentDescriptor, F[33])
    (P, a, b) = split off two final 2420-byte signatures
    require verify(lo, D("history") || P, a)
    require verify(hi, D("history") || P, b)
    return authenticated(P[34:], H(D("head") || P))
```

Use the same immutable bytes throughout. Before **both** checks pass, permit only framing, bounds, fixed key selection, cryptographic operations and byte comparisons. No body parsing, sequence reads, logging of claims, proof requests or state mutation. No single-frame trust without an expected ID and verified descriptor. For initial local inspection, a candidate I derived from the supplied R0 may be shown as unpinned after verification.

Hash the exact authenticated prefix to link history. Two valid randomized signatures over the same prefix describe one event. Always verify both signatures on receipt. Deduplicate by identical P only after verification, keep the first valid encoding, and journal and resend the exact original bytes on retry. Different masks make different prefixes. Never reconstruct signed data by reserializing parsed values.

## 3. State transitions and recovery

| Opcode | Meaning | Entire argument |
| --- | --- | --- |
| `05` | Create | Content public key followed by archive public key, 2,528 bytes |
| `06` | Rotate working keys | Same layout, both new |
| `07` | Replace administrators and recover | Fresh descriptor followed by both new working keys, 6,464 bytes |
| `01` | Claim GitHub | 16 raw Gist ID bytes followed by a 1–39 byte lowercase ASCII login |
| `02` | Claim HTTPS | ASCII hostname up to 253 bytes |
| `03` | Revoke claim | Exactly `u64(activeClaimSequence)` |
| `04` | Retire identity | Empty, permanent |

Reject unknown operations, missing or surplus bytes, padding, trailing objects and ambiguous encodings. There are no timestamps or optional fields. A login consists of nonempty `[a-z0-9]+` groups separated by single hyphens. A hostname has at least two dot-separated labels of 1–63 bytes in `[a-z0-9-]` with alphanumeric ends. Require a letter in the final label. Exclude IP literals, trailing dots and `xn--` labels. Only lowercase ASCII goes on wire. Display the Gist ID as exactly 32 lowercase hex digits in byte order.

Stage updates against `(rootHash, descriptor, sequence, head, workingEpoch, activeClaim, retired, usedKeys)`. Initialize with R0, sequence zero, `head = rootHash`, empty working state and R0 keys marked used. This initial state is local verification input. It cannot serve as a published checkpoint.

1. Require a nonretired chain, checked successor of the current sequence, and `prev` equal to the current head. At sequence 1 require create and `prev = rootHash`. Each later frame must link to the full preceding head and cannot be a create. At 2⁶⁴−1 there is no successor.
2. Creation, rotation and recovery install both working keys together. Their epoch ID is the new head. Require canonical keys, valid X-Wing inputs, distinct roles and no historical public-key reuse. Reject either reused component of an X-Wing key. Close the prior epoch and invalidate its MLS credentials, unused KeyPackages and pending invitations for new use. Restart affected direct chats with fresh group IDs. In group chats, follow the [device replacement rules](groups.md#joining-and-removing-members). Preserve old public epochs for historical checks. Ordinary rotation retains an active claim.
3. Recovery is approved by **two current administrators**, never by the proposed replacements. Require three new administrator keys and two new working keys. Activate all five atomically for subsequent records, clear the claim and invalidate old pending invitations and KeyPackages. Require a new post and fresh verification before using an account name. Preserve I, earlier history and retirement rules. Recovery cannot undo retirement.
4. Require no active claim before either claim operation. Record its sequence and head. A revoke must target exactly the active claim, then clear it. No self-revocation, duplicate revoke, revoke of a revoke or reactivation of prior claims. External availability never changes history.
5. Retirement clears the claim and ends all new use. Allow historical checks and opening previously archived files. Retirement cannot erase previously shared secrets.
6. Advance sequence and head, preserving the received frames. Commit public state only at a [verified checkpoint](witnesses.md). Never partially apply a suffix. A failed check leaves the saved checkpoint intact and blocks current status.

### Loss or theft

If one administrator is missing or exposed, freeze local use, obtain the latest verified checkpoint on clean devices and have the two unaffected administrators approve `07`. Independently check the replacement keys and test access before signing. Publish through redundant witnesses and recheck the new head. Destroy superseded signing keys, remove old device access and notify contacts. Keep archive secrets only under an explicit retention policy. Never back up ephemeral keys.

Recovery assumes a settled checkpoint. Check both surviving signer journals for an unfinished approval. If a fully signed successor exists, reconcile it through the witnesses first. If a missing signer might hold the only copy of a valid successor, a fresh round alone cannot exclude later publication. Do not bypass the journal or produce a competing successor. Keep the identity frozen until reconciled, or establish a new identity independently.

If two administrators are unavailable, there is no administrative reset. If two might be compromised, stop trusting the chain even if witnesses agree on its head. Establish a new identity and compare its ID independently with each contact. A directory, an email reset or an attacker-controlled old quorum cannot safely authorize re-pinning.

## 4. Account control

Publish a short commitment to the active, fully verified claim. The proof text is ASCII `keys.pub/1`, one space, the canonical text identity ID, one space, then unpadded canonical [Base64url](https://www.rfc-editor.org/rfc/rfc4648#section-5) of that claim’s 48-byte head. The head encodes as 64 characters and the proof is 139 bytes before an optional line ending. The claim head remains stable across working-key rotations. Recompute the expected text locally. Allow one optional final LF or CRLF only. Never search a page for a substring or treat the commitment as a standalone signature.

- **GitHub.** Create a public placeholder Gist to obtain its ID before signing. Retrieve the current [Gist API resource](https://docs.github.com/en/rest/gists/gists#get-a-gist) at `https://api.github.com/gists/{hexID}`. Require matching ID, `public == true`, `owner.login` lowercased in ASCII equal to the claimed login, and a complete `files["keyspub.txt"].content` matching the proof. Reject truncation at either level, duplicate JSON keys, missing required fields or ambiguous responses. Never follow a returned URL. Cap the decoded response at 1 MiB and proof text at 1 KiB.
- **HTTPS.** Fetch exactly `https://{hostname}/.well-known/keyspub.txt` on port 443. Require a matching body of at most 1 KiB. Use a client that [restricts outgoing destinations](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html). Resolve the absolute name, reject nonpublic and special-use addresses including mapped forms, and bind the connection to a checked address while validating TLS for the original hostname. Repeat on reconnect. Disable this check if routing cannot be enforced, and report the service as unavailable in that case.

Require authenticated HTTPS, fresh requests with cache revalidation, HTTP 200, no redirects, no cookies or credentials, and a 10-second deadline per fetch. Apply byte limits during reads. Fetch only for the selected, active, fully validated claim and match the exact requested service and normalized name. A signer can still supply hostile input. A search result must never trigger arbitrary background requests.

**Publishing.** Preview the permanent public fields. Sign and append the claim, then let the user copy the proof into the Gist or site. Until rechecked, show “Awaiting proof.” If posting fails, resume with the same proof or revoke. Removing the post stops live verification but leaves the claim on-chain. To unlink permanently append a revoke and remove the post. Replacing a claim requires revocation first.

**Reading.** On a missing or mismatched post, withhold the identity. On timeout, rate limit, transport error or ambiguous evidence show “Could not check.” Never silently substitute an old success. Bind evidence to the identity, active claim head hash and observed head. Discard results if any of these change while the check is running.

## 5. Version lifecycle

This is the first unpublished profile and supersedes all earlier sketches. Version `01` selects the exact algorithms, lengths, domains, authority policy and semantics. Reject unknown versions, domains and operations without fallback. Pin family, version, `rootHash` and descriptor history. No algorithm negotiation, dynamic suite downloads, mixed histories or silent trust migration. A change to valid encodings, cryptographic inputs or acceptance rules after publication requires another signed version, test vectors and explicit continuity rules or new identities. Require independent review before freezing this draft.

See the [fixtures and rejection cases](conformance/README.md).
