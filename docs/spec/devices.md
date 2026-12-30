# Devices, custody and loss

Start with [one owner and one sigchain](history.md#start-with-one-key). Alice signs documents directly. If she wants chat, she issues a private certificate for her Mac and registers it in the next signed snapshot. Her phone can have a different one. A key for opening files years later gets its own certificate. The owner can stay offline between changes.

| What Alice keeps | What others need |
| --- | --- |
| The public owner key and public history with padded snapshots | Anyone checking that identity can replay it. |
| Mac signer Gm with document and chat rights | A document verifier or conversation using Gm gets that certificate. |
| Phone signer Gp with chat rights | Only peers using Gp need its certificate. |
| Archive key Jm linked to Gm | A sender choosing Jm checks Jm and Gm. |
| Separately protected Archive key Jr | A sender choosing Jr checks just Jr and the owner. |

Names and descriptions in the table are local labels. The public [padded registry](history.md#padded-device-registry) commits to the current set on the same sigchain without listing devices. A private certificate supplies one key, its scope and a way to check just that registration. A group still controls its own membership. No device discovery service or second chain is required.

## One writer

The same owner key signs [public events](history.md#state-transitions) and private permissions under different domains. Serialize both with one local rollback-protected writer. Keep the exact public history, **complete private issuer records**, pairing state, protected signing preferences and pending work. Separate the export paths. Only the padded snapshot goes into the public event. Keep the issuer records, including every grant secret, private.

1. Validate the complete prior history against the journal and compare the operation, identity, intended scope and key bytes with a trusted display. Require explicit intent. Serialize all operations, including retirement. Never offer general-purpose owner signing.
2. Reserve the exact purpose, signing input and affected state **before** signing. For a device change, freeze the complete prior roster and intended result, including each survivor, omission, private certificate, V, public sequence, previous head, N, padding and sorted slots. Persist pending grants before the public signature. Recompute the expected membership for every known grant and compare it to the reserved snapshot, even on an unrelated claim. Check [space for closures](history.md#state-transitions). Verify all results, replay and atomically commit the new history and issuer state before releasing either certificate or update. Never regenerate padding to retry. Independent Archive operations and private withdrawals advance only the local revision.
3. Keep a tested, separately protected current journal or an independent way to establish its latest state. A secret backup alone cannot establish whether a later grant exists. A newer file can extend a known prefix. The longest file on hand cannot prove no other successor was signed. Never turn two restored copies into writers. If exclusive custody, freshness or an outstanding reservation cannot be established, disable writing and [establish a new identity](transitions.md#replacing-an-identity).
4. Take the same lock for direct document signing. Recheck the owner, explicit authorization, local signing preference and actual bytes at release. Moving everyday signing to a device can disable this owner action locally. Enrollment alone changes no verifier’s understanding of the owner. Nothing automatically enables a disabled path.

Using the owner on the everyday Mac is convenient but leaves identity control on that Mac. Moving it later requires trusted custody of the original, verified transfer of exclusive control and journal continuity. A non-exportable owner cannot be moved this way. If loss resilience matters, generate the owner away from everyday devices from the start. Hardware, a backup and a surviving phone each solve different problems.

### Current writer after interruption

A current writer is the one place allowed to use the owner key. The simplest installation keeps that role and its protected record on one device. For recovery after loss of an everyday device, keep the writer on a separate offline device. Normal document verification, chat and claim checking need no access to it.

Require two properties of local storage. The **journal** holds the encrypted records and exact bytes needed to resume. A small **current record** identifies the only journal state the writer can authorize. It must resist rollback independently of restoring the journal or vault. A single protected store with both properties suffices. One possible arrangement uses a non-clonable signing device that maintains an authenticated, monotonically updated record and enforces exclusive signing. Another keeps the authoritative writer and its original protected state off the machines being restored. A hardware signing API, keychain item, synchronized file, counter stored inside the backup or passkey alone establishes neither property.

Bind the current record to the owner, writer instance, nonwrapping local revision, public checkpoint, phase and authenticated contents of the entire journal including private state. Initialize before Create with previous head I. The revision advances for every durable transition, even when the public checkpoint is identical. Never expose it. Hold one exclusive lock across signing and advancement. Reject stale handles, other instances and ambiguous or missing entries. Invalidate the prior session before resuming.

| Durable phase | Only permitted next action |
| --- | --- |
| Ready | Check the exact public and private state. Stage the intended domain, exact unsigned bytes P and required private inputs. Atomically switch to Reserved before signing. |
| Reserved | After rechecking authority, finish **only this P**. If a valid result is already staged use it. Otherwise a repeat signature on this P may differ. No result can have been released yet. Verify and replay the exact frame, stage it and all permission changes, then atomically advance the current record to the new Ready revision or terminal Retired. |
| Ready after completion, or Retired | Make the new permissions effective before any output. Retry only the original durable bytes under the [release check](transitions.md#one-release-check). Retired can export history but cannot sign again. |
| Missing, inconsistent, superseded or uncertain | Hold new owner operations, including direct document signing. No guessed successor, reconstructed reservation, reset revision or second writer. |

Flush each complete staged entry before changing the current record with an exact compare-and-set. Keep the preceding entry until that switch is durable. On restart use only the entry selected by the protected record and replay the full public chain and restore the complete private set, including withdrawals. An interruption before reservation leaves no signing authority for the staged request. An interruption after reservation cannot return to the previous Ready state. A durable approval to finish the same input never overrides a later block. If a signer or user cannot complete that input, leave the writer on hold. The phases apply to each signature in a batch. Keep completed intermediate results private and locked to that batch through the final switch. Never publish a partial batch, reuse a challenge or treat missing V values as permission to replace real slots with padding.

**Restore drill.** Try a vault from before a private withdrawal and one taken during enrollment. Both can have the right public checkpoint. Neither may roll back the protected record, issue another grant or restore disabled signing. Resume only with exclusive custody and the exact independently authenticated current state. Otherwise preserve permitted historical checks and use [independent replacement](transitions.md#replacing-an-identity). No other participant has to be online.

## Private permissions

Use the [I3 binary and signing rules](history.md#binary-conventions). A private object contains one frame, bounded by its carrier with exact EOF. Sign the original bytes under the owner R. P below belongs to the permission domain only.

```
P          = I[48] || 03 || kind[1] || argument
permission = P || Sign65(owner, D("permission") || P)
reference  = H(D("grant") || P)     // kinds 01 and 02 only
```

| Kind | Argument in order | Frame bytes | Result |
| --- | --- | ---: | --- |
| `01` Device | rights[1], devicePublic[1952], V[48] | 5,360 | G names this exact signer, rights and verification secret |
| `02` Archive | A[1], custodian[48], publicKey[1..1904] | 3,409–5,312, A2 exactly 4,624 | J names this recipient and custody |
| `03` Withdraw | reference[48] | 3,407 | Permanently close G or J for this owner |

1. Require 3,407–5,360 bytes, the expected I and version, a permitted I3 reader and R from a verified contact matching I and any saved key. Verify the final 3,309 bytes against `D("permission") || P` before decoding **even the kind**. No search for keys, fallback to history, mutation or lookup by body fields first. Reject wrong domains, kinds, lengths, encodings and trailing bytes.
2. For Device accept exactly `01` document, `02` chat or `03` both. Require an independent canonical ML-DSA-65 key different from R. The owner samples a fresh independent 48-byte verification secret V per grant. V authorizes no operation and must never be derived from G or another key. For Archive require nonzero A. A2 is `02` and requires 1,216 bytes. Unsupported formats can be retained and withdrawn as opaque bytes. Never invoke an unsupported or blocked provider. Validate the [KEM key](messages.md#suite) before issuance and use.
3. Bind every reference to I and the original P. Exclude the randomized signature from the digest. The special G₀ is the public Create head. It denotes owner document signing or separately held Archive custody only. Never grant, withdraw or admit G₀ as a device. A grant reference equal to G₀ is invalid.
4. Record verified grants and withdrawals as **independent sets**. Equal P is idempotent. Keep the original signed bytes. Accept a valid withdrawal even before its target, without opening a file or talking to a site. It dominates all copies forever. Reject a malformed object without changing state. A conflict between verified inputs for one reference, reuse of the same device signing key or V for different grants, repeated Archive key under different terms or a public fork requires preserving evidence and freezing new reliance. Never resolve by arrival time.
5. A Device grant requires a live owner, the exact certificate, [continuous registration](#checking-one-device), the requested right and no known withdrawal. For Archive require those owner and withdrawal checks on J and either G₀ or a live Device certificate matching the exact custodian G. Missing or wrong-role dependencies give no authority. Public removal or private withdrawal of G also disables every J bound to it, including unknown and later-delivered certificates. Withdrawing J has no effect on any G. A retired owner can authorize nothing new. These are eligibility tests. Actual use also requires review and a fresh [release check](transitions.md#one-release-check).
6. The writer checks these conditions **before signing** and on completion. Issue only fresh keys and references. Count pending reservations against the limit. Never recycle a device key or V, an `(A, publicKey)` pair, or either the first 1,184 or final 32 bytes of any earlier A2 key, even after withdrawal. Issue a withdrawal only for an issued, unwithdrawn reference. Allow at most eight active devices and eight active Archive keys per owner, checked against the writer's complete records. An observer cannot infer the total. Reserve storage for closing each grant. If durable evidence cannot be kept, hold affected operations until recovered. Never discard an old withdrawal to free a slot.

## Checking one device

For a verified Device certificate, derive G from the original signed P and read V. Apply the [tag formula](history.md#padded-device-registry) to each authenticated event from Create to the selected checkpoint. Compare the full expected value against all eight slots locally, using constant-time comparisons. Never query a service by slot, tag, G or V. Record the result with the exact verified chain and the grant.

| Before this event | No match | Exactly one match |
| --- | --- | --- |
| Never registered | Still pending, no authority | Active |
| Active | Permanently closed | Active |
| Closed | Closed | Conflict, freeze reliance on the identity |
| Conflict | Conflict | Conflict |

An invalid event or failed check is never a negative match. A valid private withdrawal independently vetoes all use, including a later first match. Retirement closes everything. Never release on an unobserved or unchecked suffix. A valid omission after a match is sufficient evidence of removal even if no private notice arrives. Preserve any later conflict even if the tip omits the grant again. Do not silently reissue the same key, V or G. Replace with a new grant and a fresh approval.

On first presentation of a certificate, replay **all** snapshots, including when the certificate arrives after removal. On a checked extension, resume from authenticated per-grant state bound to that exact prefix or replay. A matching tip alone can skip a removal. A public reader without this certificate sees only the opaque history and cannot diagnose a grant-specific conflict. Local storage must retain the history or recover and verify it before making that decision.

**Bound the work.** One grant costs at most 1,024 HMAC evaluations and 8,192 slot comparisons per full replay. Authenticate the bounded contact and certificate first. Charge both replay and certificate work against per-peer and global limits before starting. Use bounded queues, coalesce identical work, rate-limit retries and incrementally recheck known grants. Do not scan all local contacts or all historical grants for a request. Hold affected operations on exhaustion. Never advance a permission past an unchecked event or evict negative evidence to regain capacity.

## Sharing and checking permissions

**Transport privacy.** Keep owner-signed permissions at the endpoints that need them. A [private upload route](delivery.md#one-private-route) uses a separate, independently generated key. No route appears in an owner contact, grant, public proof, or MLS credential. An opaque relay need not read the certificate or learn which change affected it. Keep G, V and private evidence out of URLs, service logs, analytics, public proofs, unencrypted MLS fields and upload headers. A certificate is transferable and reveals registration history. A peer who receives one grant or a repeated document signer can link that evidence. A group member can see the participating endpoints. Do not promise anonymity.

**First use.** Check the public contact separately. On a confidential authenticated handoff, transfer the exact signed certificate needed, any required custodian and relevant signed withdrawals. For personal use compare the owner’s current [public checkpoint](history.md#comparing-checkpoints), full G or J (64 unpadded Base64url characters), role, rights, custody and current authorization against an independent trusted owner display. Verify continuous registration for each required device. Check each required link. Explicitly approve that use only. [Group-only review](groups.md#who-may-send) can authorize a particular roster without granting personal trust. A certificate, a public pin or proof of possession alone is insufficient.

**Later use.** Retain exact evidence, approvals and permanent withdrawals across restarts. A matching contact, unchanged MLS point, old export or restored key never clears them. Record relevant changes under the same lock as the affected releases and advance a protected local revision. Stop stale sends, signatures, invitations, Archive selections and retries before another handoff. On a verified extension recompute registration even when the event is a claim or introduction. Unrelated permissions survive. No reapproval or hidden roster lookup on every message.

**Delivery.** Keep local records of authorized disclosures and unresolved notifications. Distribute the updated public contact or exact suffix to affected devices, known relying contacts and conversations. Send and retry any signed private withdrawal separately over confidential authenticated channels. For J, that withdrawal is the individual revocation mechanism. For G, use it for early denial if needed, then omit G in the next event. A still-present slot can never undo a learned denial. A peer can forward it to authorized, affected readers. Compare relevant evidence in both directions during pairing, joining and [reconnection](reconnect.md#detect-and-compare), including equal tips. When a route is disputed or includes the lost device, use an independent verified handoff. Never require the lost device to respond. Accept a valid negative statement even from an untrusted carrier after verification. No peer may supply an approval, a claim of completeness or a replacement proof of good standing. Do not attach private data to a public contact, site post, introduction, MLS public metadata or sync hint list.

**Limit.** A peer may miss or withhold a newer contact or a private withdrawal indefinitely. A privately verified grant means “authorized as last checked”. Show the source, unresolved notices and uncertainty. Ask for a new comparison on doubt. An observer cannot detect every hidden withdrawal or conflicting issuance. Participants learn the keys needed for their own purposes, can correlate reused grants and can copy evidence. Publicly sharing a device-signed document can reveal its signer and reference. Prefer deliberate owner signing for a public document when that link is unwanted. Neither confidential delivery nor this design promises anonymity.

## Enroll one device

A device is a distinct installation with one independent ML-DSA-65 signer. A chat leaf is a separate MLS client key for a specific membership. A grant authorizes a device to request those leaves. It neither admits the device nor decrypts previous traffic.

1. On the new device generate the key locally, preferably inside supported hardware. Select rights. Use a private authenticated pairing or compare the complete transaction digest independently on both displays. Never send the secret. Do not send an owner seed, MLS state, pre-generated signer or unlock credential to the device.
2. Reserve a fresh 32-byte random challenge B for this request at the **current** public checkpoint and protected writer revision. For optional pairing during Create, compare the new I and R first and bind to the unique reserved pre-Create state, sequence zero with head I. No synthetic sequence-zero contact is accepted. Bind the exact candidate key, rights and purpose. Let K be the [candidate signer ID](history.md#binary-conventions). After local confirmation the device produces

```
Q      = K[48] || 03 || I[48] || u64(currentSequence) || currentHead[48] || rights[1] || B[32]
proof  = Q || Sign65(device, D("enroll") || Q)
pair   = H(D("pair") || Q || devicePublic[1952])
```

3. Require exactly 3,495 bytes. Check K and version. Verify the final signature on the original prefix with the candidate key before checking the exact body. Compare the entire pair digest in 64 unpadded Base64url characters or its exact QR representation. Require explicit owner approval on trusted displays. Changing any input, checkpoint or relevant private state cancels the request. Consume the challenge once with the reservation.
4. Prepare the private Device certificate with the agreed rights, key and fresh V. Include its tag in the same reserved Create or next event. Finish the [writer transaction](#one-writer), then privately deliver the exact certificate and checked contact. The device verifies the owner, pairing, key, rights, active registration and absence of known withdrawals before activation. The proof stays local. Surviving devices retain their certificates across updates.

Give each device only the necessary rights. A document-only device cannot certify MLS leaves. A chat-only device cannot sign a document or signed Archive. Neither can introduce a contact, modify a claim, enroll another device, perform owner recovery or change policy on a peer. An active grant is never silently modified. Before enrollment and again before joining, show that a chat-capable device admitted for a named group administrator can exercise that person’s group powers, including expulsion. A live sibling can also admit a separately authorized device of its owner under the [group rules](groups.md#adding-another-device). Neither action issues an owner grant. For a planned change enroll a fresh key, approve and admit it, then withdraw the old one. At the device limit close an old grant first. For loss do the withdrawal first. MLS path refresh alone needs no identity event.

## Authorize an Archive key

Generate independent [A2](messages.md#suite) keys on the selected recipient device, or in a separately protected location for durable recovery. In the latter case use G₀ as custodian. This is available even with one signing key. Never use a signing secret as encryption input. A device-bound grant requires its current G. The custodian field describes the owner's authorization and cannot prove where copies exist.

Before granting, check the KEM input and demonstrate one local round trip with the intended private key. Compare the full fingerprint `H(D("archive-key") || I || A || custodian || publicKey)` over an authenticated pairing. Show the purpose and custody label to the owner. Never expose a remote general-purpose decryption test. Issue a private Archive permission. Share it only with the intended senders along with the required custodian evidence. A sender chooses and confirms each approved J separately, including any recovery recipient. Sending to a person never implies granting all of their devices a copy.

Withdraw J to end future use of that Archive key. Omit G in the next signed snapshot to end its device rights and all linked Archive permissions. If that device also held a separate secret, withdraw that permission too. Neither action can prevent opening earlier files with a retained secret.

## Losing a device

Alongside removal, cancel affected pending transfers and explicitly close that device's upload routes at their receiving hops. Use independent surviving authorization. A relay cannot discover the loss from a contact update. A leaked upload key can spend its remaining route budget but cannot grant document or chat authority. Never make withdrawal conditional on contacting a relay.

**Alice loses her Mac. She still has her phone. Bob is offline.** Alice and Bob have a direct conversation and a group with Carol. Both of Alice's devices had joined each.

1. **Determine exposure.** If the Mac held R's secret, or exclusive current writer state is uncertain, freeze suspected owner compromise and follow [independent replacement](transitions.md#replacing-an-identity). Otherwise the owner signs one Update omitting Gm, retaining Gp and refreshing all eight slots. The public checkpoint advances. I, Gp and Jr stay the same.
2. **Stop new use as soon as known.** Immediately hold suspected exposure locally. On verified omission or private withdrawal disable Gm and Jm, invalidate pending work and send the updated evidence to affected readers. Keep any private notice confidential. A local warning alone cannot authorize a portable Prune.
3. **Rekey each conversation.** Block application sends and new releases in every affected conversation until all revoked leaves have been removed by [an MLS Commit with a fresh path](groups.md#removing-access). A still-authorized participating phone can do this even when the administrator is offline. The public update alone changes no MLS secret. Repeat in both conversations, including after [partition repair](reconnect.md). A person with no surviving leaf cannot commit their own return.
4. **Catch up Bob.** An uninformed Bob might still send to the lost Mac. Once he receives the update he stops, checks the snapshots using the certificate he already has, processes required handshakes and resumes only on the checked new roster. Show notification and actual exclusion separately per conversation. Nothing proves that all holders have learned the change.
5. **Replace deliberately.** Enroll a new Mac with fresh secrets. Use a different single-use package and an authorized admission in each desired conversation. If Alice has no remaining leaf, a surviving eligible participant must act. A direct chat can wait for Alice under its existing ID. In a group a person with no remaining membership needs explicit admission. Never copy a live ratchet, pending message keys, consumed package state or a device secret from backup. An intact owner cannot admit its own replacement without a permitted participating device. Plan for [administrator loss](groups.md#creation-and-permissions) before handing out invitations. An approved [leaf replacement](reconnect.md#replace-a-stranded-leaf) requires the same healthy signer throughout. A working signer with a [proven interrupted replacement](reconnect.md#interrupted-re-entry) can continue the exact reconciliation with fresh approvals. A missing device, uncertain participation or restored copy cannot use that exception.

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
