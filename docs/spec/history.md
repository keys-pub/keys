# Keys Protocol 1 · identity history

Alice hands Bob a contact file. Bob verifies the history on his Mac and compares its details with Alice. Later she can give him a new copy to rotate her working keys or retire the identity. A valid copy proves what the owner signed. It cannot prove that no later copy exists.

**Binary conventions.** Unsigned integers are big-endian. Single octets in layouts are hexadecimal. `||` concatenates bytes. `H` returns all 48 bytes of SHA-384. `D(label)` is ASCII `keys.pub/`, the exact case-sensitive ASCII label and one NUL. Use checked arithmetic and enforce bounds while reading. [Local policy](transitions.md#local-policy) applies before starting work and at release.

## 1. Identity and authority

One ML-DSA-44 **owner key** signs the history. Keep its secret separately protected and unlock it only for identity changes. The owner can keep it offline. Everyday use needs only the working keys and the verified history. Each generation has a distinct ML-DSA-44 content signing key and a 1,216-byte [X-Wing Archive key](messages.md#suite). [MLS leaves](groups.md#device-credentials) have their own keys. Never derive two roles from one seed.

```
R = ownerPublicKey[1312]
I = H(D("identity") || 01 || R)
K = H(D("signer") || signingPublicKey[1312])
```

`I` identifies the owner across working-key changes. `K` selects an individual signer. Use separate types for these 48-byte values, verify with the exact canonical public key and enforce the role. An owner-key change always creates a new identity.

Encode both IDs as exactly **88 lowercase [Bech32m](https://github.com/bitcoin/bips/blob/master/bip-0350.mediawiki) characters**. Use the prefix `keys` for I and `ksig` for K, then `1`, 77 data characters and six checksum characters. Convert 8 to 5 bits with zero padding, without any additional version symbol. Require the expected role and an exact canonical round trip. Reject other lengths, nonzero padding, case variants and the original Bech32 checksum. Never truncate an ID.

For every ML-DSA-44 role require an approved random bit generator providing at least 192 bits of security strength for a fresh 32-byte seed. [FIPS 204 §3.6.1](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf) requires this for category 2. Seed length alone does not establish generator strength. Use maintained providers, canonical encodings, pure ML-DSA-44 with empty context and fresh hedged signing randomness. Stop if required randomness is unavailable. Sign the exact domain and record bytes. No prehash variant, algorithm negotiation or fallback. MLS retains its standard labeled inputs.

## 2. Verify before decoding

Each event carries exactly one owner signature. The first 49 bytes identify the key and profile. The last 2,420 bytes are the signature.

```
P = I[48] || 01 || u64(seq) || prev[48] || op[1] || arg
F = P || ML-DSA-44.Sign(ownerSecret, D("history") || P)
head = H(D("head") || P)
```

```
receive(F, I, R):
    require len(F) in {2526, 5054}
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
| `01` | Create | Content public key (1,312 bytes), then Archive public key (1,216 bytes) | 5,054 |
| `02` | Rotate | Both fresh working keys, same layout | 5,054 |
| `03` | Retire | Empty | 2,526 |

1. Start at sequence zero with `head = I` and no working keys. Require exactly the next sequence and the full previous head. Only Create can start a chain. Create cannot recur. Reject unknown operations, wrong lengths and all trailing data.
2. Create and Rotate install both working keys atomically. Validate key encodings and [KEM inputs](messages.md#suite). Reject reuse of the owner key, any earlier content key or either component of an earlier Archive key. The installing event's head is the working epoch. Keep old public keys for historical verification.
3. Retire permanently ends new use. Reject every subsequent event. Permit up to 1,024 events with position 1,024 reserved for retirement. At the last working generation, prepare a new identity before another rotation is needed.
4. On rotation or retirement invalidate superseded credentials, unused KeyPackages, invitations, send approvals and pending transfers. Stop sends to the old leaf. Follow the [MLS replacement rules](groups.md#joining-and-removing-members). Older signed data may remain valid historically. Rotation cannot recall a file or erase another person's copy.

**Writing.** Use one active owner history writer. On the device holding the working keys, verify new key correspondence and test an Archive round trip. On the signing device, compare the proposed public keys with the working device's trusted display and review the operation. Persist the predecessor and proposed prefix before signing. Commit the signed frame, any new keys and the new checkpoint durably before exporting. After interruption recover that exact operation. Never authorize competing successors or resume an old writer from an uncertain backup. For offline custody, carry only public inputs and the signed result between devices. Verify the full previous history against the owner's journal on the signing device.

### Loss or theft

- **Working secret exposed.** With a safe owner key and reliable journal, rotate both working keys on a clean device. Distribute the update directly and notify affected contacts independently. Recipients may keep using the old keys until they learn of the change.
- **Owner key lost.** Restore only from a protected backup when exclusive custody and the latest writer state can be established. Otherwise create a fresh identity and [verify it again](transitions.md#replacing-an-identity). An encrypted backup of a private key is another copy of its authority.
- **Owner key possibly compromised or history forked.** Freeze that identity. A holder of the owner key can sign apparently valid replacements or retirement. No event from that key can settle the dispute. Independently establish a new identity. Keep any deliberately retained Archive secrets for decryption only.

## 4. Contact exchange

Exchange a complete portable bundle by direct copy or a user-selected channel. Each record length covers F alone. The fixed header lets a reader select one installed profile and compare the entire owner key before replay.

```
bundle = I[48] || 01 || R[1312] || record[1] || ... || record[n]
record = u16(len(F)) || F
```

The header is 1,361 bytes. Require 1–1,024 records, at most 5,176,177 bytes including the header, and exact EOF. Recompute I, check every frame against the header and replay the entire history on a private copy. Do not apply a valid prefix of an invalid import. Apply a decision only if the saved state still matches the starting snapshot.

**First contact.** Compare the profile, complete ID, sequence and full head with the owner's current trusted display in person or over an independently authenticated channel. For version 1 display the sequence in decimal and the head in 64 unpadded [Base64url](https://www.rfc-editor.org/rfc/rfc4648#section-5) characters. A comparison of the file with itself proves nothing. The same ID may identify an older working generation. Require a live history for new use. A retirement is historical only. Confirm explicitly, then save the exact key, authenticated history and checkpoint. Labels are local and confer no authority.

| Incoming history for a saved contact | Local decision |
| --- | --- |
| Invalid or unrelated | Reject. Do not let arbitrary input disable the contact or replace the pin. |
| Identical authenticated prefixes | No change, even if signature bytes differ. |
| Strict prefix of the saved history | Stale. Preserve the saved state. |
| Verified extension ending in rotation | Record the new head and block superseded keys immediately. Compare the latest checkpoint with the owner before using the replacement. A newer extension invalidates pending confirmation. |
| Verified extension ending in retirement | Keep a permanent retirement record and stop new use, even if an intermediate rotation was never confirmed. |
| Different valid prefixes at the same position under the pinned owner | Preserve both histories and freeze the identity. A longer branch cannot resolve a conflict. |

Show **last verified locally** with the sequence and head. A peer may withhold a later rotation, retirement or conflicting branch indefinitely. Ask the owner to compare again when freshness matters. Do not send automatic lookups or announce a global verification state.

## 5. Version lifecycle

Version `01` identifies this entire unpublished profile. Reject unsupported record versions and domains without probing alternate formats. After publication a change to cryptographic inputs, encodings or acceptance rules requires a new reviewed profile. [Migration](transitions.md) uses independent contact comparison. Never rewrite history or automatically repin a contact.

See the [examples and rejection tests](conformance/README.md).
