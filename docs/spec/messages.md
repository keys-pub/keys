# Keys Protocol 1 · messages and files

**Draft wire profile.** Default to signed [**Queued** delivery](queued.md) for public recipients. Choose the mode before allocating any keys. Never mix modes in one envelope or switch modes automatically. A single persistent slot could later reveal the shared content key.

| Mode | Recipient at send time | What the recipient keeps | Opening policy |
| --- | --- | --- | --- |
| [Queued](queued.md) | May be offline after publishing prekeys | One protected private key per pending transfer until use or expiry | Once, on the issuing device |
| [Live](#live-delivery) | Must be present | One-use private key in memory | No replay |
| [Archive](#envelope) | May be offline | Durable archive key | Yes, without forward secrecy |

Queued and Live require fresh public authorization. Both aim for forward secrecy after erasure by all participants. Only Archive supports local-only contacts. All persistent chats use [MLS](groups.md), including two-member conversations. They have separate framing. The [Triple Ratchet comparison](sessions.md) reserves mode `04` and flags `09` only for its test build. The default profile rejects both.

## Suite

Use the [common encoding and signature rules](history.md#1-identity-and-authority) for hashes, domains, key IDs and versioning. Use maintained library implementations. No parameter negotiation, alternate encodings or classical retry.

| Purpose | Mandatory profile |
| --- | --- |
| Signing, including prekeys, allocation requests and offers | Pure ML-DSA-65, empty context, 1,952-byte public key and 3,309-byte signature |
| Archive and single-use recipient public keys | X-Wing, the hybrid of [ML-KEM-768](https://csrc.nist.gov/pubs/fips/203/final) and X25519. 1,216-byte public key and 1,120-byte encapsulation |
| Content-key wrapping | [HPKE Base](https://www.rfc-editor.org/rfc/rfc9180#section-6.1) with MLKEM768-X25519 `0x647a`, HKDF-SHA256 `0x0001`, AES-256-GCM `0x0002` |
| Payload | [RFC 8439 ChaCha20-Poly1305](https://www.rfc-editor.org/rfc/rfc8439#section-2.8), 32-byte key, 12-byte nonce, 16-byte tag |

Pin the hybrid construction and encoding to [X-Wing draft 10](https://www.ietf.org/archive/id/draft-connolly-cfrg-xwing-kem-10.html) and [HPKE PQ draft 05](https://www.ietf.org/archive/id/draft-ietf-hpke-pq-05.html). These are draft dependencies. Use the specified combiner, never concatenate independent shared secrets as a key. Require ML-KEM encapsulation key validation and strict X25519 public input checks (canonical 32-byte little-endian u below 2²⁵⁵−19, reject low-order inputs). Require rejection of all-zero X25519 agreements by the provider in both directions. Preserve ML-KEM implicit rejection. Treat failures uniformly. Verify these requirements separately from successful interoperability examples before choosing a production provider.

## Signed content

Let M be at most 2³⁶ bytes (64 GiB). Text is exact UTF-8 with no normalization. Files are opaque bytes. An epoch is the head hash of the create, rotate or recovery frame installing the working keys. K is the content signing key ID. I is the permanent identity ID.

```
P = K[32] || 01 || signingPublicKey[1952] || I[32] || epoch[32] ||
    mode[1] || binding[32] || u64(len(M)) || H(M)
S = P || ML-DSA-65.Sign(contentSecret, D("content") || P)
```

S is exactly **5,431 bytes**. Only the following contexts are valid.

| Context | Object | Mode | Binding |
| --- | --- | --- | --- |
| Detached with separate original | `S` | `00` | 32 zero bytes |
| Attached | `M || S` | `00` | 32 zero bytes |
| Signed archive, inside encryption | `M || S` | `01` | `H(header)` |
| Live, inside encryption | `M || S` | `02` | `H(header)` |
| Queued, inside encryption | `M || S` | `03` | `H(header)` |
| [Experimental invitation](sessions.md#setup), inside encryption | `M || S` | `04` | `H(header)` |

For an attached object, split off the final 5,431 bytes after bounding the stream. Check the fixed ID, version, public key and trailer. Recompute K and compare any expected signer. Verify the received prefix under the content domain **before** reading I, epoch, mode, binding, length or digest. Hashing opaque input while streaming is allowed. Require exact context, length and digest over the same immutable bytes. Release no content before all checks are complete.

Match I to the expected identity. Require an authenticated epoch authorizing exactly the signing key before attributing the result to I. A standalone valid signature without history establishes the signing key only. A superseded key might have signed after losing authority. Report historical authorization separately from a current identity. Absent a trusted timestamp, do not infer signing time. Never trigger unsolicited contact or proof requests on file open.

## Live delivery

This is a one-message exchange. It borrows the [one-use key deletion principle](https://signal.org/docs/specifications/pqxdh/#security-considerations). It does not implement Signal sessions or a ratchet. The application can relay the following bounded binary records over an untrusted transport. Use authenticated HTTPS for transport privacy and operator authentication. Endpoints authenticate the actual offers and content themselves.

1. Resolve the current, [witnessed](witnesses.md) sender and recipients, including any applicable account proofs. For each recipient generate a distinct random 32-byte challenge. Send `01 || senderI || senderEpoch || recipientI || recipientEpoch || challenge` (161 bytes). The request is untrusted. Require a user-approved session or explicit recipient consent, rate-limit new offers and cap pending offers at 32 per device. Never accept a sender identity based on the request alone.
2. The receiving device checks the requested identities and epochs independently and generates an independent, memory-only X-Wing pair. Never derive this from an archive key, vault seed or recoverable backup. Using its current content signing key, return exactly the following 4,718 bytes.

```
Q = recipientK || 01 || recipientI || recipientEpoch || senderI ||
    senderEpoch || challenge || ephemeralPublicKey[1216]
offer = Q || ML-DSA-65.Sign(recipientContentSecret, D("offer") || Q)
handle = H(D("handle") || Q)
```

3. Verify fixed length, expected recipient K, version and exact signature with the already authorized recipient signing key before parsing Q's body. Require the exact request tuple, validated fresh public key and an outstanding challenge. Reject repeated challenges or handles, reused recipient keys and any archive key. Burn the challenge and offer on first use. Do not accept an unsolicited offer. Require the envelope header to arrive within five minutes of offer creation, measured locally with continuous monotonic time. The sender enforces the same budget from request creation.
4. The receiver atomically claims the matching pending handle before decapsulation. Permit one attempt. Erase the one-use secret immediately after unwrap, even on failure. Retain only the transient content key until finalization. Reject concurrent reuse. Enforce a one-hour transfer limit from header arrival. On cancel, expiry, lock, process exit or epoch change, abort, erase pending secrets and discard incomplete output. Never persist recoverable keys, resume state, swap-backed plaintext staging or plaintext logs. A restarted device has no live offers. A failed transfer needs fresh offers and a new envelope.
5. Require the exact expected sender I, epoch and active signing key from the stored offer context, mode `02` and the actual header binding. Recheck current authorizations before delivery if the round expired. Abort on changed state or lack of quorum. No automatic resend, unsigned fallback, sender archive copy or persistent recovery slot. Including the sender requires another live offer.

The sender must erase each encapsulation secret after wrapping and destroy C, all staging keys and any copies on completion or abort. Apply the same cancellation and time limits to both endpoints. A receiver must destroy C and staging keys on completion or abort. A receiver can check its own slot and the sender's binding to the header. It cannot verify how other slots were generated or whether other participants retained secrets.

**Scope of forward secrecy.** After the sender erases all transient secrets and **every** recipient has destroyed its one-use private key and content key, later theft of the long-term signing, administrative or archive keys alone should not open recorded live traffic. The guarantee assumes honest generation, effective erasure and uncompromised endpoints during delivery. It cannot hide saved plaintext, screenshots, device snapshots, compromise during the exchange or keys retained by another recipient. A sender cannot prove remote deletion. Do not claim post-compromise healing. Reject Live where the required secret lifecycle cannot be enforced.

## Envelope

For Archive, use only the current authorized archive public key of each recipient. Warn that a later compromise of any surviving archive secret can expose recorded files. This follows from [HPKE's recipient compromise limits](https://www.rfc-editor.org/rfc/rfc9180#section-9.7.4). Archive mode never claims forward secrecy. Use signed archives by default within this mode. Require explicit confirmation to omit a sender signature.

Resolve 1–32 unique recipient identities and distinct public keys. Randomly permute the list. Use a fresh random 32-byte content key C for every new object and an independent fresh HPKE encapsulation per slot. Flags are exactly `00` for unsigned Archive, `01` for signed Archive, `03` for Live, `05` for Queued or, in the comparison build only, `09` for an experimental invitation with exactly one recipient and L=225. Reject all others. L is the byte length of M alone.

```
A       = ASCII("KEYS") || 01 || flags || u8(count) || u64(L)
info[i] = D("wrap") || A || u8(i) || handle[i]
enc, ct = HPKE.SealBase(recipientPublicKey[i], info[i], aad=A, plaintext=C)
slot[i] = handle[i][32] || enc[1120] || ct[48]
header  = A || slot[0] || ... || slot[count-1]
B       = H(header)
```

Use the [prekey handle](queued.md#1-prepare-the-receiving-device) for Queued and experimental invitations, the offer handle for Live and an independent random 32-byte handle for each Archive slot. Index from zero. Reject duplicate handles. Every slot is 1,200 bytes. The public handle links a transfer to its corresponding prekey or offer. No account name is required in the header. Count, length and mode are visible.

Set T to M for unsigned Archive, otherwise `M || S` with binding B and the required mode. Split T into consecutive 1,048,576-byte chunks. At an exact positive multiple the last chunk is full. Empty T has one empty chunk. For zero-based index j set `final` to `01` only for the last chunk and `00` otherwise.

```
nonce[j]  = 00000000 || u64(j)             # four zero bytes then eight bytes
aad[j]    = D("chunk") || B || u64(j) || final
chunk[j]  = ChaCha20Poly1305.Seal(C, nonce[j], T[j], aad[j])
object    = header || chunk[0] || ... || chunk[last]
```

Each ciphertext ends with its tag. Never reuse C to modify or resume encryption. A Queued or Archive retry may copy an unchanged finished object. Fresh encryption must always use fresh randomness.

## Opening and failure behavior

1. Only fixed routing fields, handles, bounded slots and ciphertext boundaries may be inspected before authentication. Require exact magic, version, allowed mode, count and length bounds before allocation. With `n = L + (signed ? 5431 : 0)` and `q = max(1, ceil(n / 1048576))`, accept exactly `15 + 1200*count + n + 16*q` bytes. Check arithmetic and end of stream. No trailing objects.
2. For Queued follow the [open-once procedure](queued.md#4-open-once). In the comparison build route experimental invitations exclusively to [session setup](sessions.md#setup), which applies the same procedure with flags `09` and mode `04`. Never release setup plaintext as user data. For Live use only the selected offer. For Archive try at most the declared count with one selected private key and require exactly one success. Use the same HPKE inputs and require a 32-byte C. Never expose per-slot failures or automatically change modes.
3. Authenticate every chunk with the received header hash, index and final flag. Before releasing any content require the complete stream, all tags and the signature if required. Use protected temporary storage with an ephemeral staging key for large inputs. Abort and clean up on any failure. Treat errors uniformly to peers. Never display an unsigned object as sender-authenticated.
4. Never parse embedded paths or render active content. Archive objects and standalone signatures are replayable data. Never use them as commands.

Binary is canonical. For standalone and Archive text transfer use ASCII `keys.pub/1/signed`, `keys.pub/1/signature` or `keys.pub/1/archive`, one space, then unpadded canonical Base64url. Allow one optional final LF or CRLF. Limit pasted armor to 16 MiB. Treat the prefix only as a routing hint and enforce the user-selected mode. Queued uses a binary object only. Live has no exportable armor.

See the [test vectors](conformance/README.md) and required negative cases before freezing the profile.
