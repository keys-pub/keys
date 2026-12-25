# Triple Ratchet comparison profile

**Separate experiment, disabled by default.** The proposed app uses [MLS for all chats](groups.md). Keep this two-person profile and its vectors to compare overhead, compromise recovery and implementation costs. Only a test build explicitly selecting this profile accepts its invitations and frames. No negotiation or fallback. Its state cannot turn into MLS state. To include another person, create an independent MLS group with fresh consent and no transferred content or keys.

## When a session helps

| Property | Independent Queued objects | Direct session |
| --- | --- | --- |
| First send | One prekey, recipient can be offline | One prekey for an invitation. Wait for acceptance before sending chat text |
| Next 100 messages to one person | 100 more allocations, which can exhaust the pool | No new allocation. The other person can be offline |
| Exposure after a temporary device compromise | A copied pool exposes objects addressed to those keys. Unrelated fresh prekeys remain independent | A copied chain can expose a run of messages. Later fresh exchanges can restore confidentiality against a passive observer |
| Failure isolation | One lost key affects one object | State loss or a missing frame can stall the thread |
| Metadata | Allocator learns each request | Fewer allocator contacts, but a stable session ID, signing key IDs, ordering and message sizes are visible to the relay |
| Cost | 1,200-byte slot per recipient plus signed content | Two ratchet states, durable writes and a 3,309-byte signature per frame. No per-message HPKE or embedded signing public key |
| Sharing | Up to 32 recipients and large files | One peer and bounded text. Start a separate transfer for a file |

Signal's [Triple Ratchet, revision 4 §§3, 5–8](https://signal.org/docs/specifications/doubleratchet/) mixes a classical Double Ratchet message key with a Sparse Post-Quantum Ratchet (SPQR) message key. [ML-KEM Braid](https://signal.org/docs/specifications/mlkembraid/) spreads the post-quantum exchange across traffic. Every message advances symmetric chains. A fresh post-quantum contribution takes multiple messages and traffic in both directions. This profile changes setup, signatures, framing, ordering and storage. It is not interoperable with Signal.

**Recovery has conditions.** Once an intruder loses device access and becomes passive, fresh unknown ratchet contributions can protect subsequent traffic. Do not promise a message count, recovery while only one person sends, or recovery from continuing interference, stolen identity authority or compromised randomness. Replace suspected keys and start over on clean devices. Deleted prior message keys protect recorded traffic only if no earlier state, staging secret or plaintext copy survives. An unread backlog can still be exposed. Signatures provide public evidence of signed ciphertext and rule out claims of Signal-style deniability.

## Setup

Use the [shared encoding](history.md#2-verify-before-decoding) and [Queued allocation and one-use rules](queued.md). U is the inviter and V the invitee. Pin distinct identities and both current working epochs. Obtain one fresh prekey from V. U independently generates an X25519 pair with public key X0 and a uniformly random 32-byte seed Z. Neither may come from an X-Wing component, previous session or archive.

```
T   = 01 || U[32] || epochU[32] || V[32] || epochV[32] || X0[32] || handle[32]
sid = H(D("session-id") || T)
M   = T || Z[32]
ecRoot || pqRoot = HKDF-SHA256(salt=sid, IKM=Z, info=D("session-init"), L=64)
```

The only invitation is a [single-slot signed envelope](messages.md#envelope) with flags `09`, mode `04`, exact M length 225, the actual prekey handle and binding `H(header)`. Total length 6,887 bytes. No user text or armor. Never display, export or retain the inner bytes. The encrypted invitation may be relayed unchanged. Do not expose a general signing interface for this type.

1. U commits pending state and the exact encrypted invitation to a protected outbox before sending. Erase Z, the wrapping material and intermediate copies after initializing both ratchets. V verifies the Queued envelope under the dedicated flags and mode, including all tags and signature, before decoding T. Require the signer, identities, epochs and prekey handle to match the exchange. Validate X0 before using it. Require fresh [witness checks](witnesses.md) and explicit consent.
2. V atomically consumes the prekey, installs session state and queues the first encrypted acceptance. Finish destruction of the prekey and temporary secrets before dispatch. U enters active state only after authenticating that acceptance. V may send subsequent frames in order. Repeated delivery of an identical invitation may only resend the cached acceptance bytes. It must never reinitialize state or trigger a new approval. Persist an invitation hash for this purpose. Expire unaccepted invitations at the prekey's receive deadline.
3. Never automatically replace an active session. Allow one pending invitation per pair. If both initiate, compare the two fully authenticated session IDs lexicographically and retain the lower pending ID at both endpoints. Discard the other session and burn its allocation. Require explicit acceptance. If peers disagree on active state, stop and reconcile. Restart only with consent, a new prekey, new keys and a new ID.

## Ratchet profile

Use [HKDF per RFC 5869](https://www.rfc-editor.org/rfc/rfc5869) with SHA-256 throughout this section. All outputs named as keys are 32 bytes. Split concatenated outputs left to right.

- **Classical.** Use Signal revision 4 §3 without header encryption. U owns X0 and uses `RatchetInitBob` with ecRoot. V uses `RatchetInitAlice` with ecRoot and X0. Thus V can send first without a second prekey. Use fresh X25519 keys and enforce the [public input and all-zero checks](messages.md#suite). `KDF_RK` is HKDF with salt equal to the current root, IKM equal to the DH output, info `D("session-root")`, length 64 for next root then chain key. Derive the message key and next chain key by HMAC-SHA256 under the current chain key over single octets `01` and `02` respectively. Fail on absent chains. NS, NR and PN follow §3 with zero-based message numbers. No skipped keys in this ordered profile.
- **Post-quantum.** Pin the wire format and transition outputs to [Signal SPQR 1.7.1](https://github.com/signalapp/SparsePostQuantumRatchet/tree/9b848ebbdc8d27571859806d2d55a56206d95dd3). Initialize V with direction A2B and U with B2A. Set `auth_key=pqRoot`, version and minimum version V1, `max_jump=1`, `max_ooo_keys=1`. Use the exact serialized message from `send` as Q, including its index. Pass the entire Q to `recv` once in order. Require V1 and a 32-byte message key on every step, including acceptance. Never negotiate, omit the PQ contribution or separately encode its index. A compatible implementation must match these outputs. Provider state serialization is private.
- **Combination.** With message keys e and p from the classical and PQ steps, derive `mk = HKDF-SHA256(salt=p, IKM=e, info=D("session-hybrid") || sid, L=32)`. Both steps must succeed on the same candidate state. Erase both inputs and mk after use. Do not keep an initialization seed to regenerate old state.

The pinned SPQR implementation is an interoperability reference. Its repository specifies AGPL-3.0-only. Production provider selection, licensing review and independent verification are release gates. The default conformance crate does not link it.

## Signed frame

```
A = senderK[32] || 01 || sid[32] || direction || u64(seq) ||
    dh[32] || u32(PN) || u32(N) || u16(len(Q)) || Q || nonce[12]
C = AES-256-GCM-SIV.Seal(mk, nonce, plaintext, aad=D("session-aad") || A)
F = A || C || ML-DSA-65.Sign(senderContentSecret, D("session-frame") || A || C)
```

Use [RFC 8452](https://www.rfc-editor.org/rfc/rfc8452) with a fresh random nonce and the complete 16-byte tag at the end of C. Use `00` for V to U and `01` for U to V. Each direction has an independent transport sequence starting at zero which never resets on a DH step. Require 1–2,048 bytes of Q starting with `01`. Plaintext is exactly `01` for V's first acceptance, `02 || text` for 1–65,535 UTF-8 bytes or `03` for close. No other controls. Never interpret text as a command.

1. Require 3,455–71,037 bytes. Only read the fixed 65-byte routing prefix, select the expected peer key from local session state and check version. Verify the signature over the untouched prefix and ciphertext before parsing ratchet headers or invoking either receive step. Reject unknown sessions without a lookup. The outer signature exposes the signing key ID but protects the ratchet decoder from unauthenticated input.
2. Validate direction, lengths and expected sequence. Reject old frames without advancing. Buffer at most 64 verified future frames and 4 MiB per session as ciphertext. Request missing bytes by sequence. Never skip ahead. For the current DH key require exactly the next N. On a new DH key require PN to match the old receiving chain length and N zero. Apply Signal's DH step and the SPQR transition on private copies, derive mk and open with the complete A. Reject invalid tags, roles, types or text with no state change.
3. Commit both candidate ratchets, counters and the accepted event in one rollback-protected transaction before display. For sending, serialize transitions with receives, commit the two new states with the exact signed outbox bytes before transmission, and retransmit only those bytes. Never encrypt twice from the same committed state. Wipe superseded states, message keys and uncommitted copies. A crash may lose displayed text. It cannot justify replaying the receive step.

## Delivery and lifecycle

Use an authenticated store-and-forward service with immutable slots keyed by `(sid, direction, seq)`. Accept an identical retry, reject conflicting writes and expose gaps. The service can delay, fork or drop data. It cannot authorize state changes. Keep the last 30 days of encrypted frames for catch-up, bounded by 64 MiB per session. Block further sending if storage is full. Irrecoverable gaps require an explicit new invitation. Neither party needs the allocator after setup.

Recheck both public identities when sending and before releasing received content. Use the 30-second witness window and explicitly authorized background refresh while unlocked. Queue intent on outages. Invalidate on retirement, recovery or working epoch change. End on authenticated close, explicit local reset, 30 days without authenticated activity or before any counter would wrap. A suppressed close cannot force remote deletion. Tombstone closed IDs, discard secret state and never reopen from a backup. Exclude state and plaintext from sync, snapshots, logs and backups. Lock cancels pending work and purges unwrapped state. Uncertain durable writes, rollback or device migration require a fresh session. Never silently fall back to a file, another algorithm or an older session.

See the [conformance and release tests](conformance/README.md).
