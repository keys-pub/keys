# Keys.pub Protocol 2 · files and standalone signatures

**Send a file** through the selected [MLS conversation](groups.md). The same bytes can travel over a peer connection or by file. Send one encrypted attachment to the approved roster. To reach a different audience, select or create the corresponding conversation before encrypting.

**Export an archive** creates an independently decryptable object for independently verified recipient keys. It can travel outside a conversation and be reopened. Never create a durable copy as part of a send or fall back to export on delivery failure. Standalone signatures remain available for text and files.

[Local policy](transitions.md#local-policy) governs both formats and standalone signatures. Recheck immediately before releasing a result. Blocking a profile cancels its pending sends. Signing and Archive operations work offline. Check the [latest local history](history.md#4-contact-exchange) before new use. A peer may have changed keys since the last exchange. Saved ciphertext and signatures retain their original profile forever.

## Suite

Keys.pub Protocol 2 fixes **one HPKE suite** for [MLS](groups.md#cryptographic-profile) and Archive. Use the three HPKE columns of [MLS PQ draft 09, Table 2, row `0x0020`](https://datatracker.ietf.org/doc/html/draft-ietf-mls-pq-ciphersuites-09#table-2). The MLS code identifies a larger suite that also specifies its hash and signature scheme. Never serialize that code as an HPKE algorithm ID or add a suite selector to a file.

| HPKE component | Identifier and algorithm |
| --- | --- |
| KEM | `0x647a` MLKEM768-X25519 (X-Wing), 1,216-byte public key, 1,120-byte encapsulation |
| KDF | `0x0002` HKDF-SHA384 |
| AEAD | `0x0003` ChaCha20-Poly1305, 32-byte key, 12-byte nonce, 16-byte tag |

Use [HPKE Base](https://www.rfc-editor.org/rfc/rfc9180.html#section-6.1) with the hybrid mapping in [HPKE PQ draft 05 §4](https://www.ietf.org/archive/id/draft-ietf-hpke-pq-05.html#section-4) and [concrete hybrid KEMs draft 04 §4.2](https://www.ietf.org/archive/id/draft-irtf-cfrg-concrete-hybrid-kems-04.html#section-4.2). Use the provider's specified KEM derivation and combiner unchanged, including SHAKE256 and SHA3-256 internally. The HPKE KDF selection does not replace either. Use maintained providers. Reject unsupported versions or suites without negotiation, probing or retry.

Share implementations only. MLS owns its init, leaf and tree keys, labels and contexts. Archive generates independent, durable recipient keys and uses only the [slot inputs below](#archive-envelope). Never reuse seeds, key pairs, encapsulation randomness or HPKE contexts across roles. Both file formats use [ChaCha20-Poly1305](https://www.rfc-editor.org/rfc/rfc8439.html#section-2.8) directly for chunks with independent file keys. Apply the [Protocol 2 hash and signature rules](history.md#2-verify-before-decoding) to standalone and archive signatures.

Require ML-KEM encapsulation key validation and strict X25519 public input checks (canonical 32-byte little-endian u below 2²⁵⁵−19, reject low-order inputs). Require rejection of all-zero X25519 agreements by the provider in both directions. Preserve ML-KEM implicit rejection. Treat failures uniformly. Verify these Protocol 2 requirements separately from successful interoperability examples before choosing a production provider.

## Signed content

Let M be at most 2³⁶ bytes (64 GiB). Text is exact UTF-8 with no normalization. Files are opaque bytes. The [working epoch](history.md#what-a-fingerprint-identifies) starts at the head of Create and changes with each subsequent key installation. Claim events leave it unchanged. I is the 48-byte permanent identity ID. K is the 48-byte signer ID of the selected public key.

For a [one-key identity](history.md#start-with-one-key) the owner can sign attached or detached documents in mode `00`. Use the same content domain and layout as a working signer. After any pair is installed require its current content signer, even if the owner key is available. Refuse direct owner signatures for Archive in every state. [Certifying a chat leaf](groups.md#device-credentials) uses a separate input domain. Only MLS leaf keys authenticate MLS messages. Signing a document leaves the chain unchanged.

```
P = K[48] || 01 || signingPublicKey[1312] || I[48] || epoch[48] ||
    mode[1] || binding[48] || u64(len(M)) || H(M)
S = P || ML-DSA-44.Sign(selectedSigningSecret, D("content") || P)
```

S is exactly **3,982 bytes**. Only the following contexts are valid.

| Context | Object | Mode | Binding |
| --- | --- | --- | --- |
| Detached with separate original | `S` | `00` | 48 zero bytes |
| Attached | `M` followed by `S` | `00` | 48 zero bytes |
| Signed archive, inside encryption | `M` followed by `S` | `01` | `H(header)` |

For an attached object, split off the final 3,982 bytes after bounding the stream. Check the fixed ID, version, public key and trailer. Recompute K from the embedded public key. If a signing key is pinned, compare every byte of that key. Verify the received prefix under the content domain **before** reading I, epoch, mode, binding, length or digest. Hashing opaque input while streaming is allowed. Require exact context, length and digest over the same immutable bytes. Release no content before all checks are complete.

Match I to the expected identity. Require an authenticated 48-byte epoch from the pinned history authorizing exactly the signing key and mode before attributing the result to I. Check the latest accepted history separately. An owner signature from before installation is historical at most. A standalone valid signature without history establishes the signing key only. A superseded key might have signed after losing authority. Report historical authorization separately from the latest locally accepted state. Absent a trusted timestamp, do not infer signing time. Never initiate network activity on file open.

## MLS attachments

A [one-key identity](groups.md#from-one-key-to-a-group) can send and receive attachments through an accepted MLS conversation. The group delivers the file key. No permanent recipient encryption key or extra history event is involved.

A file may be up to 64 GiB. An MLS application frame in this profile is at most 128 KiB. Encrypt the file once with an independent random key. Send only a small descriptor inside an [MLS PrivateMessage](https://www.rfc-editor.org/rfc/rfc9420.html#section-15). The encrypted object travels separately, so a delayed or missing object never blocks later messages.

Protocol 2 defines this format. The [MLS attachments proposal](https://datatracker.ietf.org/doc/html/draft-sullivan-mls-attachments-01) also separates the file from its reference. Protocol 2 uses its existing chunk format and an independent key delivered inside the message. No exporter, extra key agreement, recipient slots or per-file signature is required. The sender's MLS authentication covers the descriptor, including the exact digest of the encrypted bytes.

### Descriptor and object

Use [Protocol 2 binary conventions](history.md#1-identity-and-authority). Let G be the 48-byte MLS group ID, e the sending MLS epoch and I the full 48-byte identity ID authorized for the authenticated sending leaf in that epoch. Use the original MLS context when receiving, including during catch-up. L counts the original plaintext bytes. Use a random 32-byte message ID and fresh random 32-byte content key C per attachment. The creation time is unsigned Unix time in seconds.

```
prefix     = 01 || 04 || messageID[32] || u64(L) || u64(created)
B          = H(D("attachment") || G || u64(e) || I || prefix)
blob       = chunks(C, B, file)
descriptor = prefix || C[32] || H(blob)[48]
```

The descriptor is the entire 130-byte MLS application payload, including the common version, type and message ID. Never put the key in public authenticated data, a URL, a log, a preview or an exposed header. Never interpret untrusted names, paths or fetch targets. Use the [shared chunk format](#file-chunks). Check the ciphertext digest even after successful decryption. Anyone holding C could generate valid chunk tags, but only the authenticated descriptor identifies the bytes sent.

### Send and receive

1. **Prepare.** Pin group ID, kind, epoch, confirmed transcript hash, sender and audience in the send confirmation. Resolve pending changes first. Encrypt into private staging and hash the exact ciphertext. Keep one immutable copy of the blob for peer transfer. No address or provider is part of a descriptor.
2. **Send.** Recheck the [local roster and outbox](groups.md#ordering-and-offline-delivery). Pause releases and retries during [competing changes](groups.md#choosing-one-successor) or a suspected split. [Reconnection](reconnect.md) invalidates approvals tied to a discarded branch. Never transfer pending file keys between branches. If the epoch, transcript or membership has changed, destroy the pending key and staging data. Reconfirm and generate a fresh key, ID and blob. Otherwise atomically advance MLS state and retain the exact encrypted MLS message and a durable reference to the ciphertext. Erase C and transient copies. Hand off the MLS message to the intended roster. Give those peers the same opaque blob by direct copy or file, in either order. Retry only the original encrypted bytes. A handoff does not prove delivery.
3. **Receive.** Only process the descriptor after MLS authentication and replay checks. Validate type, exact size, time and L. For a valid, unexpired descriptor, persist the pending key separately under device-bound, independently disposable protection in the same transaction as the MLS state advance. Keep keys and unredacted descriptors out of message history, backups and sync. Save only the metadata needed for display outside the protected pending entry. Never keep old MLS secrets for pending files. Mark expired or malformed descriptors unavailable and retain no key. Consume the authenticated MLS message without waiting for the blob. An earlier blob has no authority. A user can select the file when the descriptor arrives.
4. **Save.** On explicit user action, read the matching peer transfer or user-selected file. Accept only the digest in the authenticated descriptor. Never follow a path or URL supplied by a peer. Stream to protected staging. Check the exact byte count, chunk authentication, digest, expiry and EOF before releasing anything. A failed transfer may retry the same immutable object while the key remains. On lock or cancellation wipe unwrapped secrets and incomplete plaintext. Store temporary plaintext only under a fresh memory-only staging key. Prevent concurrent saves for the same pending key. Never expose a partial result. On successful save erase the pending key and staging material. Declining, leaving, losing membership or resetting the device also clears pending keys.
5. **Expiry.** Use checked arithmetic and trustworthy UTC. Times are whole Unix seconds. Reject creation times over five minutes ahead. Require `now < created + 2592000` (30 days) at acceptance and completion. Purge expired secrets before use after sleep or restart. A missing object or suspect clock blocks saving. Device time rollback must never revive an expired transfer. Delete pending local transfer copies at expiry. Bound local storage and show unavailability on eviction or missing peer data. Expiry cannot erase an exported copy.

### Security boundaries

- A new member receives no earlier descriptor or key. Never automatically forward attachments or old references across a membership boundary. A removed member may retain a key or plaintext it already received. Deleting a local copy cannot revoke them.
- A recorded transfer can remain exposed while a device retains a pending key, a decryptable earlier MLS state or an unconsumed initial KeyPackage secret. Forward secrecy depends on actual erasure by all participants. This profile makes no memory-only or enforceable single-view promise. Remote erasure cannot be verified. A saved plaintext copy survives.
- For the first transfer to an offline contact, use the [MLS invitation flow](groups.md#joining-and-removing-members). A previously exchanged KeyPackage is necessary. Keep the Welcome, encrypted message and blob available for handoff. Established chats need no fresh KeyPackage per file. For a standalone file that must reopen without chat state, explicitly choose Archive.

## Archive envelope

Every recipient must have an approved [Archive key](history.md#add-working-keys). A one-key contact cannot receive an Archive. Anyone can produce an unsigned Archive for eligible recipients without creating a sender identity. Signing the Archive requires an installed working signer.

**Why keep an archive header?** Alice should be able to copy one file to a new Mac and open it repeatedly offline with her matching archive private key, even if she never joined a chat. Attachments and archives use the [same file encryption](#file-chunks). Only the way a recipient obtains the file key needs to differ. MLS delivers it in a conversation. An archive carries a copy encrypted to each selected recipient in its own header. Opening the file needs no conversation, network access or per-file key database.

MLS could deliver a key for long-term storage, but each recipient would have to save and restore that key separately. An [MLS exporter](https://www.rfc-editor.org/rfc/rfc9420.html#section-8.5) also depends on a particular group epoch. A later epoch cannot regenerate its output. Never retain old MLS state or replay a Welcome to reopen files. Follow the [MLS deletion schedule](https://www.rfc-editor.org/rfc/rfc9420.html#section-9.2).

For Archive, use only the latest locally accepted Archive public key for each independently compared contact. Warn that a later compromise of any surviving archive secret can expose recorded files. This follows from [HPKE's recipient compromise limits](https://www.rfc-editor.org/rfc/rfc9180#section-9.7.4). Archive mode never claims forward secrecy. Use signed archives by default within this mode. Require explicit confirmation to omit a sender signature.

Resolve 1–32 unique recipient identities and distinct public keys. Randomly permute the list. Use a fresh random 32-byte content key C for every new object and a fresh single-shot [HPKE Base](#suite) operation per slot. Flags are exactly `00` for unsigned Archive or `01` for signed Archive. Reject all others. L is the byte length of M alone.

```
A       = ASCII("KEYS") || 01 || flags || u8(count) || u64(L)
info[i] = D("wrap") || A || u8(i)
enc, ct = HPKE.SealBase(recipientPublicKey[i], info[i], aad=A, plaintext=C)
slot[i] = enc[1120] || ct[48]
header  = A || slot[0] || ... || slot[count-1]
B       = H(header)
```

Index from zero. Each slot is 1,168 bytes. Count, length and signature presence are visible. Set T to M for unsigned Archive, otherwise `M || S` with binding B and mode `01`. The complete archive is `header || chunks(C, B, T)`. Do not use a group introduction or a matching local label as a recipient pin.

## File chunks

For both formats use the full 48-byte B value from that format and a unique content key per object. Split T into consecutive 1,048,576-byte chunks. At an exact positive multiple the last chunk is full. Empty T has one empty chunk. For zero-based index j set `final` to `01` only for the last chunk and `00` otherwise.

```
nonce[j]  = 00000000 || u64(j)             # four zero bytes then eight bytes
aad[j]    = D("chunk") || B || u64(j) || final
chunk[j]  = ChaCha20Poly1305.Seal(C, nonce[j], T[j], aad[j])
chunks(C, B, T) = chunk[0] || ... || chunk[last]
```

Each ciphertext ends with its tag. Never reuse C to modify or resume encryption. A retry may copy unchanged ciphertext. Never reuse a key between an attachment and an archive. Fresh encryption must always use fresh randomness.

For `n = len(T)`, set `q = max(1, ceil(n / 1048576))`. The exact encrypted payload length is `n + 16*q`. Check arithmetic and EOF. For attachments n is L. For signed Archive n includes the additional 3,982 bytes.

## Opening an archive

Opening is read-only and repeatable under a trusted profile. Time offline does not affect opening. For a blocked profile use only the [reviewed recovery path](transitions.md#existing-files-and-signatures). After rotation, allow an explicitly retained historical archive private key for decryption only. A new key cannot restore an old file. Losing the last matching key loses access. A signed file includes the verification key. Attributing it to a known identity still requires [authenticated history](#signed-content), which can be checked locally.

1. Inspect only fixed routing fields, bounded slots and ciphertext boundaries before authentication. Require exact magic, version, allowed flags, count and length bounds. Accept only `15 + 1168*count + n + 16*q` bytes. No trailing objects.
2. Try every declared slot with one selected private key and require exactly one success. Use the fixed suite and `HPKE.OpenBase(enc, secret, info[i], A, ct)` with the received A and the slot's actual index. Require a 32-byte C. Never expose per-slot failures. HPKE Base alone gives no sender identity.
3. Authenticate every chunk with the received header hash, index and final flag. Before releasing any content require the complete stream, all tags and the signature if required. Use protected temporary storage with an ephemeral staging key for large inputs. Abort and clean up on any failure. Treat errors uniformly to peers. Never display an unsigned object as sender-authenticated.
4. Never parse embedded paths or render active content. Archive objects and standalone signatures are replayable data. Never use them as commands.

Binary is canonical. For standalone and Archive text transfer use ASCII `keys.pub/1/signed`, `keys.pub/1/signature` or `keys.pub/1/archive`, one space, then unpadded canonical Base64url. Allow one optional final LF or CRLF. Limit pasted armor to 16 MiB. Treat the prefix only as a routing hint and enforce the user-selected mode.

See the [test vectors](conformance/README.md) and required negative cases before freezing the profile.
