# Devices, custody and loss

A [one-key identity](history.md#start-with-one-key) is already useful. Alice can sign a file with no device list. To chat on the same computer she enrolls its own signer once. To survive losing that computer she first puts owner authority and current writer state somewhere independent of it.

```
Alice's identity I
  owner R, one serialized sigchain
    Mac grant Gm       document + chat     its own MLS leaf per conversation
      Archive Jm       encrypted files selected for this key
    phone grant Gp     chat only           different MLS leaves
    offline Archive Jr separately kept     optional recovery recipient
```

The names in this picture are private labels. Grant rights, public keys, links, counts and timing of exchanges can be visible to holders of a contact file. The public history contains no chat roster, conversation ID, peer names, device names, passkey information or messages.

## One writer

Only the owner signs the [ten history operations](history.md#state-transitions). Give the writer a single rollback-protected journal containing its exact signed chain and last issued state. The writer can be offline. Exchange public inputs and signed results. It need never sign a routine chat message or receive MLS secrets. Device holders cannot append even if all of them agree.

1. Validate the complete prior history against the journal and compare the operation, identity, intended scope and key bytes with a trusted display. Require explicit intent. Serialize all operations, including retirement. Never offer general-purpose owner signing.
2. Durably reserve the next sequence, predecessor, exact P and necessary private openings **before** signing. If interrupted, resume that P only. Never sign another successor because a publication failed. Atomically store the resulting frame, new checkpoint and change to local permissions before making it available. Export the identical bytes on retry.
3. Keep a tested, separately protected current journal or an independent way to establish its latest state. A secret backup alone cannot establish whether a later grant exists. A newer file can extend a known prefix. The longest file on hand cannot prove no other successor was signed. Never turn two restored copies into writers. If exclusive custody, freshness or an outstanding reservation cannot be established, disable writing and [establish a new identity](transitions.md#replacing-an-identity).
4. Direct document signing takes the same lock and rechecks the initial authority immediately before release. All signing and grant decisions recheck policy, input bytes and live state at release. A restored device or stale scheduled operation cannot revert delegated mode.

Using the owner on the everyday Mac is convenient but leaves identity control on that Mac. Moving it later requires trusted custody of the original, verified transfer of exclusive control and journal continuity. A non-exportable owner cannot be moved this way. If loss resilience matters, generate the owner away from everyday devices from the start. Hardware, a backup and a surviving phone each solve different problems.

## Enroll one device

A device is a distinct installation with one independent ML-DSA-65 signer. A chat leaf is a separate MLS client key for a specific membership. A grant authorizes a device to request those leaves. It neither admits the device nor decrypts previous traffic.

1. On the new device generate the key locally, preferably inside supported hardware. Select rights. Use a private authenticated pairing or compare the complete transaction digest independently on both displays. Never send the secret. Do not send an owner seed, MLS state, pre-generated signer or unlock credential to the device.
2. The owner reserves a fresh 32-byte random challenge N for this request, including I, next sequence, previous head, candidate key, rights and purpose. Let K be the [candidate signer ID](history.md#binary-conventions). After local confirmation the device proves possession to the owner. The proof is private enrollment material, separate from the public event.

```
Q      = K[48] || 02 || I[48] || u64(next) || previous[48] || rights[1] || N[32]
proof  = Q || Sign65(device, D("enroll") || Q)
pair   = H(D("pair") || Q || devicePublic[1952])
```

3. Bound the proof to exactly 3,495 bytes. Check K and version, verify the final signature on the original prefix with the candidate public key, then require exact equality to the local request. Compare the whole pair digest in 64 unpadded Base64url characters and show the rights and identity in plain language. A comparison on one untrusted host cannot establish the second display. Require explicit owner approval. Consume or cancel the challenge once, including on a head change or key mismatch.
4. Append GrantDevice with just the agreed rights and key. The device verifies the returned contact against the agreed owner, predecessor, sequence, key and rights before activation. Its grant reference G is the authenticated head of that event. Export the updated contact to relevant peers. A proof alone grants no access. A peer verifies the owner's grant and cannot infer physical possession or hardware backing from it.

Give each device only the necessary rights. A document-only device cannot certify MLS leaves. A chat-only device cannot sign a document or signed Archive. Neither can introduce a contact, modify a claim, enroll another device, perform owner recovery or change policy on a peer. An active grant is never silently modified. For a planned change enroll a fresh key, approve and admit it, then withdraw the old one. At the device limit close an old grant first. For loss do the withdrawal first. MLS path refresh alone needs no identity event.

## Authorize an Archive key

Generate independent [A2](messages.md#suite) keys on the selected recipient device, or in a separately protected location for durable recovery. In the latter case use G₀ as custodian. This is available even with one signing key. Never use a signing secret as encryption input. A device-bound grant requires its current G. The custodian field describes the owner's authorization and cannot prove where copies exist.

Before granting, check the KEM input and demonstrate one local round trip with the intended private key. Compare the full fingerprint `H(D("archive-key") || I || A || custodian || publicKey)` over an authenticated pairing. Show the purpose and custody label to the owner. Never expose a remote general-purpose decryption test. Append GrantArchive. Share the resulting J with the updated contact. A sender chooses and confirms each approved J separately, including any recovery recipient. Sending to a person never implies granting all of their devices a copy.

RevokeArchive stops future use of J while leaving unrelated keys and device permissions intact. RevokeDevice cascades only to grants with that exact custodian. If a device also held an unrecorded copy of a separate secret, revoke that grant too and reassess exposed ciphertext. A retained secret can open earlier files under the [recovery policy](transitions.md#existing-files-and-signatures). A replacement key cannot.

## Losing a device

**Alice loses her Mac. She still has her phone. Bob is offline.** Alice and Bob have a direct conversation and a group with Carol. Both of Alice's devices had joined each.

1. **Determine the exposure.** If the Mac held R's secret or the current owner journal may be stale, do not assume the phone has recovery authority. Freeze suspected owner compromise. Use the [independent procedure](transitions.md#replacing-an-identity). If the owner is safe and current, sign RevokeDevice(Gm) from the separate writer. No missing-device acknowledgment is required.
2. **Stop new use immediately on learning it.** Share the full extension over any available route, independently warn contacts and cancel compromised reservations, stale approvals, pending transfers and retries. A verified withdrawal takes effect even when supplied by an untrusted courier. Invalidate Gm and Jm. Preserve Gp, Jr and the pin for Alice. A stale phone or contact file can never reinstate Gm.
3. **Rekey each conversation.** Block application sends and new releases in every affected conversation until all revoked leaves have been removed by [an MLS Commit with a fresh path](groups.md#removing-access). A still-authorized participating phone can do this even when the administrator is offline. The signed withdrawal alone changes no MLS secret. Repeat in both conversations, including after [partition repair](reconnect.md). A person with no surviving leaf cannot commit their own return.
4. **Catch up Bob.** An uninformed Bob may send to the lost device. After learning the change he stops, verifies the history, processes required handshakes and resumes only on the checked new roster. Show exposure until each conversation is addressed. A local success cannot certify global delivery or deletion.
5. **Replace deliberately.** Enroll a new Mac with fresh secrets. Use a different single-use package and an authorized admission in each desired conversation. If Alice has no remaining leaf, a surviving eligible participant must act. A direct chat can wait for Alice under its existing ID. In a group a person with no remaining membership needs explicit admission. Never copy a live ratchet, pending message keys, consumed package state or a device secret from backup.

| Recovery goal | What must survive |
| --- | --- |
| Same identity | Exclusive owner control and reliable current writer state. A surviving device grant alone is insufficient. |
| Future chat | A trustworthy live membership and a permitted path to admit the fresh device. Without either, verify a fresh conversation independently. |
| Readable history | A trusted device retaining plaintext or an explicitly made protected export. No automatic transfer in this draft. A copy increases exposure. |
| Earlier encrypted files | A matching original recipient secret or an original recipient who can still decrypt. A recovery slot must have been chosen at encryption. |

For a clean failure without suspected theft the same fresh-device procedure applies. A missing owner with active devices can leave limited existing permissions usable under local policy while the loss is assessed, but grants cannot be extended. If authority is uncertain, stop new reliance. A stolen owner or competing owner histories have no safe in-band resolution. There is no recovery server or standing witness set.

## Hardware and passkeys

A hardware-backed signer performs pure ML-DSA-65 over the exact typed input. An unlock method can instead release access to encrypted software material. Distinguish these in both the provider interface and UI. Require capability checks, a public-key round trip and positive and negative signature tests. Never mislabel software as hardware, export a secret to satisfy a provider or silently downgrade. [Apple's Secure Enclave interface](https://developer.apple.com/documentation/cryptokit/secureenclave/mldsa65) motivates the choice of 65 for durable signing. It does not make every Mac or removable security key compatible. A hardware-only owner lost with its hardware can be unrecoverable.

[WebAuthn](https://www.w3.org/TR/webauthn-3/) assertions are tied to a relying party and sign a prescribed structure. A synced passkey may appear on multiple devices. Neither an assertion nor a credential ID counts as an owner signature, device proof, grant or device identity. Where supported, a [PRF](https://www.w3.org/TR/webauthn-3/#prf-extension) may help an explicitly selected provider unlock a local encrypted envelope. Keep it optional and out of the wire protocol. Do not enable a recovery product until the envelope, independent fallback, provider loss, downgrade protection and restore on a clean device have been reviewed and tested. A relying party, iCloud or keys.pub must never be required for offline verification or authority.

See [client boundaries and acceptance tests](macos.md).
