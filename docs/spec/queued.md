# Queued delivery with one-time prekeys

Bob enables offline delivery on one Mac. Before going offline he publishes a small pool of signed, single-use **public** encryption keys, called prekeys. Alice takes one and encrypts a file while Bob's Mac is asleep. She sends the encrypted object through any store-and-forward channel. When Bob returns, he opens it once and destroys the matching private key. Alice can be offline at that point.

**When protection starts.** A copy of Bob's device state while the private prekey is still present can expose the pending file. After Alice erases her temporary secrets and every recipient erases its private prekey, content key and staging keys, later compromise of their remaining key stores should leave previously recorded ciphertext confidential. This assumes honest endpoints, independent generation and effective deletion. Upload, allocation, transport delivery and a displayed expiry time do not establish deletion. Saved plaintext remains readable.

## What comes from Signal

[Signal PQXDH §§3–4](https://signal.org/docs/specifications/pqxdh/) lets a recipient leave public key bundles on a server before going offline. The server hands out one-time keys and removes them from inventory. The recipient deletes the corresponding private keys after successful initial decryption. PQXDH also allows a signed last-resort post-quantum key when one-time stock runs out. When no one-time keys are used, the recipient must rotate and erase the relevant reusable secrets before later compromise stops threatening that initial exchange.

For ongoing conversations Signal derives new message keys and mixes in fresh secrets. Its [Triple Ratchet](https://signal.org/docs/specifications/doubleratchet/#the-triple-ratchet-combining-secure-messaging-protocols-for-hybrid-security) combines the Double Ratchet with the [Sparse Post-Quantum Ratchet](https://signal.org/blog/spqr/). That state lets an established conversation continue without fetching a new bundle for each message.

Keys borrows asynchronous one-time key distribution. Each independent Queued file or message consumes one signed X-Wing prekey per recipient. The [Keys envelope](messages.md#envelope) already wraps an independent random content key. Independent objects have no conversation ratchet, last-resort key or automatic healing. Stock is finite while offline. [MLS conversations](groups.md) use dedicated KeyPackages, including for one-to-one chats. A signed Queued file can carry an invitation. The [Triple Ratchet experiment](sessions.md#setup) has a separate test-only setup envelope.

## 1. Prepare the receiving device

Enable Queued explicitly for a public identity. Use a single receiving device per working epoch. To move devices or recover from loss, rotate the working keys and replace the entire pool. Warn that this makes unopened transfers to the old epoch unavailable. Do not clone, synchronize, export or restore prekeys.

Use the [common binary rules](history.md#2-verify-before-decoding) and [X-Wing profile](messages.md#suite). `issued` is an unsigned Unix timestamp in whole seconds. The recipient's current content key signs each record independently.

```
P = recipientK[32] || 01 || recipientI[32] || recipientEpoch[32] ||
    u64(issued) || prekeyPublic[1216]
prekey = P || ML-DSA-65.Sign(recipientContentSecret, D("prekey") || P)
handle = H(D("prekey-handle") || P)
```

Require exactly 4,630 bytes. The handle commits to the recipient, epoch, time and public key and remains stable across randomized signatures. Check size, version and expected K, then verify the original prefix with the current witnessed content key before decoding anything else. Require the exact expected identity and epoch. Validate the entire hybrid public key. Reject reuse of either component from known archive, Live or other prekeys. Never derive prekeys from persistent seeds.

| Window | Rule |
| --- | --- |
| Allocate and finish encryption | `issued <= now < issued + 604800` (7 days) |
| Receive and finish opening | `issued <= now < issued + 1209600` (14 days) |

Use checked arithmetic and trustworthy UTC at each endpoint. Both limits run from generation. This leaves at least seven days to open a newly encrypted file, assuming consistent clocks and unchanged authorization. Never extend validity on retransmission, reboot or clock rollback. Block on suspect clock state. At expiry destroy unused secrets even when the service is unreachable. If powered off, locked or otherwise unable to erase, purge expired keys before processing anything on next access. Confidentiality against storage compromise depends on actual erasure.

Generate 32 independent pairs initially. Persist the verified public record, handle, epoch and protected private secret **before** publishing. Refill toward 32 available keys when fewer than eight remain, with a cap of 128 unexpired private keys per identity including allocated keys awaiting use. Stop at the cap even if the service claims depletion. Refresh expiring inventory when online. Never discard a secret solely because the service reports it allocated or absent.

Protect each private prekey separately with a device-bound, independently deletable secret. Exclude both from backups, sync, snapshots, logs and recoverable journal copies. Deleting a database row encrypted under a reusable vault key is insufficient. Require reviewed erasure and rollback protection for the key store and consumption journal before enabling Queued. On inconsistent or restored state disable the pool and require a fresh epoch. Keep only public metadata and opaque references outside protected storage across lock. Clear unwrapped copies immediately.

## 2. Allocate once

Use one configured allocation service independent of [history witnesses](witnesses.md). Its replicas must share one durable, serialized allocation state. Use the same HTTPS, binary and canonical path rules as the history service. Apply fixed request and response lengths before allocation. All error bodies are empty. Neither sender nor recipient may use a URL supplied in a key record. The allocation service sees both IDs and timing. It never receives private keys, content keys or plaintext. Delivery of the encrypted file itself requires no trusted mailbox.

| Request | Behavior |
| --- | --- |
| `PUT /protocol/1/prekeys/I` | One prekey. Verify against the current witnessed recipient and check the allocation window. Store a new record as available (201). Identical verified P is idempotent (200) and never restores availability. Reject collisions or reuse (409). |
| `GET /protocol/1/prekeys/I/count` | Return a two-byte unsigned count of currently allocatable keys. Treat this public count as an untrusted refill hint. |
| `POST /protocol/1/prekeys/I/take/J` | J is the sender's canonical identity. Accept the signed allocation request below. Return one prekey (200) or empty (204). No speculative prefetch. |

```
R = senderK[32] || 01 || senderI[32] || senderEpoch[32] ||
    recipientI[32] || recipientEpoch[32] || requestID[32] || u64(requestTime)
take = R || ML-DSA-65.Sign(senderContentSecret, D("take") || R)
```

Require exactly 3,510 bytes. Generate a fresh random request ID per recipient per send after user confirmation. Check the fixed header and authenticate R against J's witnessed key before body decoding. Require both path IDs, both current epochs and `abs(now - requestTime) <= 60` seconds. Reject invalid requests (400), excess input (413), unavailable freshness (503) and rate-limit by sender, recipient and source (429). Never allocate on a failed check.

Atomically remove one eligible record from availability and persist the result keyed by `(J, requestID)` before replying. Prefer the oldest eligible record. Within the request window a matching retry returns that same result, including empty. Reject a different R for that ID or a now-ineligible original result (409). Do not reallocate on timeout or cancellation. Retain request deduplication through the acceptance window and spent-key tombstones through expiry. A repeated upload cannot revive a spent key. Reject all old epochs after rotation, recovery or retirement.

## 3. Send without contacting Bob

1. Obtain fresh [witnessed authorizations](witnesses.md#freshness-and-replay) for sender and recipients and check selected account proofs. Take and independently verify one prekey for each recipient. Never trust an allocator to certify ownership or uniqueness. Require a known-good clock and an open allocation window. The requested identity and epoch come from the sender’s verified state, never from the returned prekey.
2. Before encryption, durably mark each handle and public key used locally through expiry. Reject repeated handles or key components, including across concurrent sends. Abandon already allocated keys on partial failure. Recheck authorization before sending if stale. Abort on changed authority, expired key or missing quorum.
3. Create a signed [envelope](messages.md#envelope) with flags `05`, content mode `03` and each prekey's handle in its slot. Use only these public keys. Apply the Live sender erasure rules. Send the finished binary object through a file transfer, email attachment or untrusted queue. A retry may resend **only the identical object**. A new encryption needs new allocations and a new content key. Never append an archive or recovery slot.
4. If any pool is empty, expired or unreachable, report the affected recipient and retain only intent. Offer a new attempt after refill or an explicit switch to Live. Archive requires a separate decision with its retention warning. No downgrade, mixed modes or background sends.

## 4. Open once

The receiving device stores the exact signed prekey it issued. A valid local handle routes to a single private key. The service has no role at open time. Local states are `pending → checking → consumed` or `expired`.

1. Bound and stage the entire encrypted input privately. Require flags `05`, the exact envelope length and exactly one matching local handle. Reject unknown, expired, consumed or ambiguous handles. Require an unlocked device and exclusive access to that pending key. Serialize competing attempts. No remote error oracle or application-level read receipt.
2. Recheck the stored record, recipient ID and epoch, time and key correspondence. Use only that slot to unwrap C. Validate every tag, the full signed content in mode `03`, the actual header binding and end of stream. Stage plaintext only under a fresh memory-only staging key. Never trust the allocation request as the sender's identity. Verify the embedded signature before reading its identity fields.
3. Require user-approved network access to validate the sender and recipient against current witnessed epochs before release. Require the embedded signing key to match the active sender key exactly. Check the expected sender if selected. Do not automatically fetch arbitrary proofs on file open. If quorum is unavailable, keep the encrypted object and retry later. A changed sender epoch invalidates that message. A changed recipient epoch or retirement invalidates its entire old pool. Warn before intentional rotation. Purge invalidated secrets on detection.
4. Malformed or unauthenticated input must not consume a valid pending key. On failure before commit erase transient copies, discard staging and release the lock. Bound local attempts and require explicit retry. An interrupted check with no commit may restart from ciphertext. Never resume from saved plaintext or C.
5. After all checks and user acceptance, recheck the receive window and epoch. Durably mark the handle consumed before releasing any output. Destroy the private prekey, its storage secret, C and transient copies. Confirm deletion before publishing verified output, then erase staging secrets. On restart finish pending destruction before any access. A crash after marking may lose delivery. If deletion cannot be confirmed, block release and resume cleanup on restart. Never resurrect a key or deliver twice. Keep consumption tombstones through expiry. On lock cancel active checks and wipe memory. Unused protected prekeys survive ordinary lock and restart.

An untrusted allocator can withhold, exhaust or duplicate public keys. Different senders cannot detect all duplicates. At most one authorized object can be accepted per private key. Other deliveries may be lost. A sender cannot know whether a recipient erased a secret. For multiple recipients the last remaining copy determines exposure. Rotation after suspected theft protects future allocations once verified. It cannot protect a pending file if its private prekey was already copied.
