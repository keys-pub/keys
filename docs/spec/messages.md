# Keys.pub Protocol 2 · files and standalone signatures

**Send a file** through the selected [MLS conversation](groups.md). The same bytes can travel over a peer connection or by file. Send one encrypted attachment to the approved roster. To reach a different audience, select or create the corresponding conversation before encrypting.

**Export an archive** creates an independently decryptable object for independently verified recipient keys. It can travel outside a conversation and be reopened. Never create a durable copy as part of a send or fall back to export on delivery failure. Standalone signatures remain available for text and files.

[Local policy](transitions.md#local-policy) governs both formats and standalone signatures. Recheck immediately before releasing a result. Blocking a profile cancels its pending sends. Signing and Archive operations work offline. Check the [latest local history](history.md#contact-exchange) before new use. A peer may have changed keys since the last exchange. Saved ciphertext and signatures retain their original profile forever.

## Suite

Keys.pub Protocol 2 fixes **one HPKE suite** for [MLS](groups.md#cryptographic-profile) (C2) and Archive (A2) in this draft. Each format can change independently. Use the three HPKE columns of [MLS PQ draft 09, Table 2, row `0x0020`](https://datatracker.ietf.org/doc/html/draft-ietf-mls-pq-ciphersuites-09#table-2). The MLS code identifies a larger suite that also specifies its hash and signature scheme. Never serialize that code as an HPKE algorithm ID or add a suite selector to a file.

| HPKE component | Identifier and algorithm |
| --- | --- |
| KEM | `0x647a` MLKEM768-X25519 (X-Wing), 1,216-byte public key, 1,120-byte encapsulation |
| KDF | `0x0002` HKDF-SHA384 |
| AEAD | `0x0003` ChaCha20-Poly1305, 32-byte key, 12-byte nonce, 16-byte tag |

Use [HPKE Base](https://www.rfc-editor.org/rfc/rfc9180.html#section-6.1) with the hybrid mapping in [HPKE PQ draft 05 §4](https://www.ietf.org/archive/id/draft-ietf-hpke-pq-05.html#section-4) and [concrete hybrid KEMs draft 04 §4.2](https://www.ietf.org/archive/id/draft-irtf-cfrg-concrete-hybrid-kems-04.html#section-4.2). Use the provider's specified KEM derivation and combiner unchanged, including SHAKE256 and SHA3-256 internally. The HPKE KDF selection does not replace either. Use maintained providers. Reject unsupported versions or suites without negotiation, probing or retry.

Share implementations only. MLS owns its init, leaf and tree keys, labels and contexts. Archive generates independent, durable recipient keys and uses only the [slot inputs below](#archive-envelope). Never reuse seeds, key pairs, encapsulation randomness or HPKE contexts across roles. Both file formats use [ChaCha20-Poly1305](https://www.rfc-editor.org/rfc/rfc8439.html#section-2.8) directly for chunks with independent file keys. Apply the [Protocol 2 hash and signature rules](history.md#verify-before-decoding) to standalone and archive signatures.

Require ML-KEM encapsulation key validation and strict X25519 public input checks (canonical 32-byte little-endian u below 2²⁵⁵−19, reject low-order inputs). Require rejection of all-zero X25519 agreements by the provider in both directions. Preserve ML-KEM implicit rejection. Treat failures uniformly. Verify these Protocol 2 requirements separately from successful interoperability examples before choosing a production provider.

## Signed content

**Document 03 (S3).** Let M be at most 2³⁶ bytes (64 GiB). Text is exact UTF-8 with no normalization. Files are opaque bytes. Use [I3 keys and conventions](history.md#binary-conventions). Select the signer and its authority before signing. Use the explicitly chosen owner K and Create head G₀ or an approved device K and its exact live private G with document rights. Never retry as another signer. No new event. The same rule applies to signing an Archive. An independent decryption grant is never a signer.

```
P = K[48] || 03 || 03 || signingPublicKey[1952] || I[48] || G[48] ||
    mode[1] || binding[48] || u64(len(M)) || H(M)
S = P || Sign65(selectedSigningSecret, D("content") || P)
```

The two octets after K are S3 then I3. S is exactly **5,512 bytes**. Its signed prefix is 2,203 bytes and its signature is 3,309 bytes. A signature over a document digest in this fixed record still uses pure ML-DSA over the complete domain and P. Only these contexts are valid.

| Context | Object | Mode | Binding |
| --- | --- | --- | --- |
| Detached with separate original | `S` | `00` | 48 zero bytes |
| Attached | `S \|\| M` | `00` | 48 zero bytes |
| Signed Archive, inside encryption | S in its own encrypted record, then encrypted M | `01` | `H(D("archive") \|\| header)` |

### Verify the header first

1. **Read S only.** Select the expected context locally. For attached input read exactly 5,512 bytes before M. A detached input must end there. For a signed Archive read S from the first authenticated chunk. Require the fixed K, allowed S3 and I3 pair and a canonical public key. Recompute K and compare pinned bytes where available. Enforce a [work budget](delivery.md#resource-limits) even for local input.
2. **Authenticate the declaration.** Verify the original first 2,203 bytes with the content domain and the following signature. Only after verification interpret I, G, mode, binding, L and digest. Require the exact context, `L ≤ 2^36`, local limits, the applicable authority and approval. Never look up an unknown key automatically. A local user can explicitly request only the mathematical check. For a live push of an attached document require [D2](delivery.md#exchange) and current signer authority before Ready. A signed Archive can reveal the author only to a reader with a matching secret. Apply the [Archive checks](#opening-an-archive) after outer admission.
3. **Receive M.** Stream exactly L bytes into protected staging under the reservation. Compare H(M) with the signed digest and require exact EOF. For an immutable attached file with a known size, also check `size = 5512 + L` before reading M. Never allocate from L alone. Verify the same bytes that will be released. Recheck authorization, destination and local policy before publishing anything. No rendering, indexing or partial output during verification.

S3 authenticates a **promise about bytes** before they arrive. It cannot establish that an original matches until the final digest check. A signer must know the final length and digest before creating S. Hash an immutable source first or spool it privately under a separate limit. Abort on changes. Never try the earlier suffix layout, even on a bad header.

Check four separate facts.

1. **Mathematical result.** Distinguish a verified header from a complete match of the original bytes, length, digest and mode.
2. **Authority.** Match I and R against the authenticated contact. For G₀ require R. For G require the exact [private Device certificate](devices.md#private-permissions), matching key and document rights. A standalone signature contains the verification key and reference, never the certificate, V or a stable slot index. Its holder can link the signer. Without the certificate report the cryptographic result only.
3. **Current local authority.** Check the live owner, [continuous registration](devices.md#checking-one-device) for G, known withdrawals, conflicts and applicable approval for that signer. Enrollment cannot change G₀. A withdrawn grant can support only a historical association. A valid signature provides no trusted signing time.
4. **Who checked the owner?** Show directly compared, [introduced](introductions.md) with scope, or unconfirmed. Never conflate a signature with personal verification. An unknown key can yield a mathematical result alone. Never contact a network service on open.

## MLS attachments

Each admitted [chat device](groups.md#from-one-key-to-a-group) can send and receive attachments through an accepted MLS conversation. The group delivers the file key. The descriptor is the receiver’s authenticated advance notice of the blob. No permanent recipient encryption key or extra history event is involved.

A file may be up to 64 GiB. An MLS application frame in this profile is at most 128 KiB. Encrypt the file once with an independent random key. Send only a small descriptor inside an [MLS PrivateMessage](https://www.rfc-editor.org/rfc/rfc9420.html#section-15). The encrypted object travels separately, so a delayed or missing object never blocks later messages.

Protocol 2 defines this format. The [MLS attachments proposal](https://datatracker.ietf.org/doc/html/draft-sullivan-mls-attachments-01) also separates the file from its reference. Protocol 2 uses its existing chunk format and an independent key delivered inside the message. No exporter, extra key agreement, recipient slots or per-file signature is required. The sender's MLS authentication covers the descriptor, including the exact digest of the encrypted bytes.

### Descriptor and object

Use [Protocol 2 binary conventions](history.md#binary-conventions). Let groupID be the 48-byte MLS group ID, e the sending epoch, th the full 48-byte confirmed transcript hash, I and G the 48-byte owner ID and device grant authenticated for the sending leaf at that epoch. Use the original MLS context when receiving, including during catch-up. L counts the original plaintext bytes. Use a random 32-byte message ID and fresh random 32-byte content key C per attachment. The creation time is unsigned Unix time in seconds.

```
prefix     = 02 || 04 || messageID[32] || u64(L) || u64(created)
B          = H(D("attachment") || groupID || u64(e) || th || I || G || prefix)
blob       = chunks(C, B, file)
descriptor = prefix || C[32] || H(blob)[48]
```

The descriptor is the entire 130-byte MLS application payload, including the common version, type and message ID. Never put the key in public authenticated data, a URL, a log, a preview or an exposed header. Never interpret untrusted names, paths or fetch targets. Use the [shared chunk format](#file-chunks). Check the ciphertext digest even after successful decryption. Anyone holding C could generate valid chunk tags, but only the authenticated descriptor identifies the bytes sent.

### Send and receive

1. **Prepare.** Pin group ID, kind, epoch, confirmed transcript hash, sending grant and exact audience of (I, G) pairs in the send confirmation. Resolve pending changes first. Encrypt into private staging and hash the exact ciphertext. Keep one immutable copy of the blob for peer transfer. No address or provider is part of a descriptor.
2. **Send.** Recheck the [local roster and outbox](groups.md#ordering-and-offline-delivery). Pause releases and retries during [competing changes](groups.md#choosing-one-successor) or a suspected split. [Reconnection](reconnect.md) invalidates approvals tied to a discarded branch. Never transfer pending file keys between branches. If the epoch, transcript or membership has changed, destroy the pending key and staging data. Reconfirm and generate a fresh key, ID and blob. Otherwise atomically advance MLS state and retain the exact encrypted MLS message and a durable reference to the ciphertext. Erase C and transient copies. Hand off the MLS message to the intended roster. Send the descriptor first. Offer the same opaque blob by [admitted transfer](delivery.md#object-checks) or an explicit local file exchange. A chosen spool can hold the ciphertext under the offline recipient’s previous private allocation. Retry only the original encrypted bytes. A handoff does not prove delivery.
3. **Receive.** Only process the descriptor after MLS authentication and replay checks. Validate type, exact size, time and L. For a valid, unexpired descriptor, persist the pending key separately under device-bound, independently disposable protection in the same transaction as the MLS state advance. Keep keys and unredacted descriptors out of message history, backups and sync. Save only the metadata needed for display outside the protected pending entry. Never keep old MLS secrets for pending files. Mark expired or malformed descriptors unavailable and retain no key. Consume the authenticated MLS message without waiting for the blob. Never automatically receive, fetch or cache a blob on the client before accepting its descriptor. A user who already has an independently transferred file can select it after acceptance.
4. **Save.** On explicit user action, derive the exact wire count from L using the [chunk formula](#file-chunks). Reserve it before requesting the matching transfer or reading a user-selected file. Require the exact count and digest from the authenticated descriptor. Never follow a path or URL supplied by a peer. Stream to protected staging. Check the exact byte count, chunk authentication, digest, expiry and EOF before releasing anything. A failed transfer may retry the same immutable object while the key remains. On lock or cancellation wipe unwrapped secrets and incomplete plaintext. Store temporary plaintext only under a fresh memory-only staging key. Prevent concurrent saves for the same pending key. Never expose a partial result. On successful save erase the pending key and staging material. Declining, leaving, losing membership or resetting the device also clears pending keys.
5. **Expiry.** Use checked arithmetic and trustworthy UTC. Times are whole Unix seconds. Reject creation times over five minutes ahead. Require `now < created + 2592000` (30 days) at acceptance and completion. Purge expired secrets before use after sleep or restart. A missing object or suspect clock blocks saving. Device time rollback must never revive an expired transfer. Delete pending local transfer copies at expiry. Bound local storage and show unavailability on eviction or missing peer data. Expiry cannot erase an exported copy.

### Saving after a group change

A release to a peer and a save on the receiving device are separate operations. An epoch, audience or lineage change invalidates any pending outgoing approval for the descriptor or blob. Stop retries. A new delivery requires explicit approval and fresh material. A local save cannot authorize redelivery.

When accepting a descriptor, bind the protected entry to the exact **receiving membership**, original installed point, sender, audience, file digest and deadline. At save and again at final write, apply [the release check](transitions.md#one-release-check) to the local destination. Use the original authenticated context for the file reader. Require an intact accepted lineage, uninterrupted receiving membership, matching local authorization, allowed dependencies, trusted time and complete file. Keep the key out of backups. If a relevant decision changes during staging, withhold output and discard temporary plaintext. Re-evaluate under a fresh local decision.

A normal refresh, continuous replacement or expansion need not destroy a valid local pending entry. Bob can explicitly save a matching file he already received from Alice while she is offline. Show its original audience. Carol, who joined later, gets no descriptor, key, preview, quote or reference. Do not request or relay it into her new group. Hold on unresolved authority or a disputed branch. Never move a pending key off a discarded lineage. Purge it on confirmed discard, loss of membership, local reset or expiry. Removing Bob and admitting the same healthy grant again cannot revive his old pending entry. These rules cannot revoke a copy already exported.

### Security boundaries

- A new member receives no earlier descriptor or key. Never automatically forward attachments or old references across a membership boundary. A removed member may retain a key or plaintext it already received. Deleting a local copy cannot revoke them.
- A recorded transfer can remain exposed while a device retains a pending key, a decryptable earlier MLS state or an unconsumed initial KeyPackage secret. Forward secrecy depends on actual erasure by all participants. This profile makes no memory-only or enforceable single-view promise. Remote erasure cannot be verified. A saved plaintext copy survives.
- For the first transfer to an offline contact, use the [MLS invitation flow](groups.md#invitations-and-joining). A previously exchanged KeyPackage is necessary. Keep the Welcome, encrypted message and blob available for handoff. Established chats need no fresh KeyPackage per file. For a standalone file that must reopen without chat state, explicitly choose Archive.

## Archive envelope

Each recipient slot must name an approved [Archive grant](devices.md#authorize-an-archive-key) during preparation. A one-key contact without an Archive grant cannot receive one. Anyone can produce an unsigned Archive for eligible recipients. Signing requires [document authority](#signed-content), even if the sender has no decryption key.

**Why keep an archive header?** Alice should be able to copy one file to a new Mac and open it repeatedly offline with her matching archive private key, even if she never joined a chat. Attachments and archives use the [same file encryption](#file-chunks). Only the way a recipient obtains the file key needs to differ. MLS delivers it in a conversation. An archive carries a copy encrypted to each selected recipient in its own header. Opening the file needs no conversation, network access or per-file key database.

MLS could deliver a key for long-term storage, but each recipient would have to save and restore that key separately. An [MLS exporter](https://www.rfc-editor.org/rfc/rfc9420.html#section-8.5) also depends on a particular group epoch. A later epoch cannot regenerate its output. Never retain old MLS state or replay a Welcome to reopen files. Follow the [MLS deletion schedule](https://www.rfc-editor.org/rfc/rfc9420.html#section-9.2).

Check each directly compared recipient’s public contact and [private evidence](devices.md#sharing-and-checking-permissions). The contact alone supplies no encryption key. Show the owner and each selected J, including any offline recovery key. A separate recovery slot is optional and increases exposure. Never silently include the sender or other devices. Recheck every approval, withdrawal, device custodian’s registration and key before release. If a selected grant closes, abandon the prepared object and request a new decision. A later compromise of any surviving recipient secret can expose recorded files under [HPKE's recipient compromise limits](https://www.rfc-editor.org/rfc/rfc9180#section-9.7.4). Archive has no forward secrecy. Prefer signed Archives. Require explicit confirmation to omit a sender signature.

Resolve 1–32 distinct active `(I, J)` pairs with distinct A2 public keys and components. Several can belong to one person. Randomly permute the slots. Use a fresh random 32-byte content key C and independent single-shot [HPKE Base](#suite) operations. A is the 15-byte prefix below. The first octet after the magic selects A2. The next is `00` for unsigned or `03` for S3. Reject any other combination. L counts M alone. No grant IDs are exposed in the slots.

```
A       = ASCII("KEYS") || 02 || signatureFormat || u8(count) || u64(L)
info[i] = D("wrap") || A || u8(i)
enc, ct = HPKE.SealBase(recipientPublicKey[i], info[i], aad=A, plaintext=C)
slot[i] = enc[1120] || ct[48]
header  = A || slot[0] || ... || slot[count-1]
B       = H(D("archive") || header)
```

Index from zero. Each slot is 1,168 bytes. Count, length and signature presence are visible. For unsigned Archive the complete file is `header || chunks(C, B, M)`. For signed Archive use `header || chunks(C, B, M, S)` with binding B and mode `01`. The first encrypted record contains S alone. Do not use a group introduction or a matching local label as a recipient pin.

## File chunks

For both formats use the full 48-byte B value from that format and a unique content key per object. Split the L original bytes into consecutive 1,048,576-byte chunks. At an exact positive multiple the last chunk is full. An empty original has one empty chunk. For a signed Archive only, **prepend S as its own chunk** before the first original byte. This costs one extra 16-byte tag. Never combine the header with content or reset the index. Let T be this ordered list of plaintext chunks. For zero-based index j set `final` to `01` only for the last chunk and `00` otherwise. S, when present, always has index 0 and final `00`. The first original chunk then has index 1. For attachments and unsigned Archives the first original chunk has index 0.

```
nonce[j]  = 00000000 || u64(j)             # four zero bytes then eight bytes
aad[j]    = D("chunk") || B || u64(j) || final
chunk[j]  = ChaCha20Poly1305.Seal(C, nonce[j], T[j], aad[j])
chunks(C, B, file[, S]) = chunk[0] || ... || chunk[last]
```

Each ciphertext ends with its tag. Never reuse C to modify or resume encryption. A retry may copy unchanged ciphertext. Never reuse a key between an attachment and an archive. Fresh encryption must always use fresh randomness.

Set `q = max(1, ceil(L / 1048576))`. The exact encrypted payload length is `L + 16*q + s`, where `s = 5528` for a signed Archive and `0` otherwise. Use checked arithmetic and exact EOF. Even a signed empty file has two tags.

### One reader, two release decisions

Use one bounded chunk reader for both purposes. Pass it the independently validated length, binding and content key. Keep output in private staging, inaccessible to previews, indexing and other applications. Check the final flag, exact length and EOF before a single [release check](transitions.md#one-release-check). Commit only to the approved destination. On failure, cancellation, lock or expiry discard staged plaintext and temporary keys. A successful chunk alone never authorizes partial release.

For an attachment require the authenticated descriptor, full blob digest, current authorization and unexpired local key retention through the final check. For Archive require exactly one valid recipient slot, the exact header binding and any required signature and historical-authority result. A file opened later uses the user's explicit local reading policy. Neither path can fall through to the other parser.

## Opening an archive

Opening is read-only and repeatable under a trusted profile. Time offline does not affect opening. For a blocked profile use only the [reviewed recovery path](transitions.md#existing-files-and-signatures). After rotation, allow an explicitly retained historical archive private key for decryption only. A new key cannot restore an old file. Losing the last matching key loses access. A signed file includes the verification key. Attributing it to a known identity still requires [the contact and any required private certificate](#signed-content), which can be checked locally.

1. Inspect only fixed routing fields, bounded slots and ciphertext boundaries before authentication. Require exact magic, version, allowed signature format, count and length bounds. Compute q and s from the [chunk formula](#file-chunks). Accept only `15 + 1168*count + L + 16*q + s` bytes. No trailing objects.
2. Try every declared slot with one selected private key and require exactly one success. Use the fixed suite and `HPKE.OpenBase(enc, secret, info[i], A, ct)` with the received A and the slot's actual index. Require a 32-byte C. Never expose per-slot failures. HPKE Base alone gives no sender identity.
3. Authenticate the first chunk with the received header hash, index and final flag. For a signed file read exactly the 5,528-byte encrypted S3 record. Verify its tag before examining S. Verify the signature, mode `01`, binding B, the same L as A and applicable author policy before reading **any** original file chunks. Stop on failure. For a small file this can mean receiving the whole Archive. Authenticate all subsequent chunks, verify H(M) where signed and require exact EOF. Use protected temporary storage with an ephemeral staging key for large inputs. Abort and clean up on any failure. Treat errors uniformly to peers. Never display an unsigned object as sender-authenticated.
4. Never parse embedded paths or render active content. Archive objects and standalone signatures are replayable data. Never use them as commands.

Binary is canonical. For standalone and Archive text transfer use ASCII `keys.pub/2/signed`, `keys.pub/2/signature` or `keys.pub/2/archive`, one space, then unpadded canonical Base64url. Allow one optional final LF or CRLF. Limit pasted armor to 16 MiB before decoding. Decode incrementally within the type and resource limits. Do not use armor on a D2 route. Treat the prefix only as a routing hint and enforce the user-selected mode.

See the [test vectors](conformance/README.md) and required negative cases before freezing the profile.
