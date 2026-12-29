# Conversations, people and devices

**Keys.pub Protocol 2 · Chat 02 (C2) · design draft.** Use one [Messaging Layer Security](https://www.rfc-editor.org/rfc/rfc9420.html) (MLS) group for a direct conversation or a group chat. A **person** is one pinned owner I for purposes of this conversation. A **device** is an endpoint `E = I[48] || G[48]` authorized by a live chat grant G on that owner's sigchain. A **leaf** is one such endpoint's cryptographic position in this conversation. Each device holds separate MLS secrets and has a different leaf in every conversation. One owner may have several leaves and still has one voice in personal consent.

This counts verified identities. No decentralized rule can prove that two independently presented owners are different human beings. [RFC 9750 §§6.1 and 6.7](https://www.rfc-editor.org/rfc/rfc9750.html#section-6.1) describes this division between MLS and the application. The identity history establishes authority, a Commit changes membership, and a local decision controls who may receive the next message. None substitutes for the others.

## From one key to a group

Alice and Bob start with [one owner key each](history.md#start-with-one-key). To chat, each grants a local signer chat permission. This requires no second physical device, Archive key or additional sigchain. Separating the owner in advance makes it possible to withdraw this first device later. The owner never signs chat traffic.

| Example action | People | Admitted devices after the Commit |
| --- | ---: | --- |
| Alice creates a direct group and adds Bob at epoch 1 | 2 | Alice's Mac and Bob's laptop |
| Alice enrolls her phone in her sigchain only | 2 | Same two at epoch 1 |
| Admit her phone at epoch 2 | 2 | Alice's Mac, her phone and Bob's laptop |
| Alice withdraws the Mac and her phone removes its leaf at epoch 3 | 2 | Alice's phone and Bob's laptop |
| Alice proposes Carol and Bob commits the expansion at epoch 4 | 3 | Alice's phone, Bob's laptop and Carol's tablet |

The example assumes no intervening Commits. Each new member receives only the joining epoch onward. To keep the original private conversation open use a [separate group](#starting-a-separate-group). [Check the example bytes](conformance/README.md). Messages, approvals, rosters and group identifiers stay out of the public sigchain.

## Cryptographic profile

C2 allows only I2 contacts. Use MLS 1.0 [RFC 9420](https://www.rfc-editor.org/rfc/rfc9420.html) with [draft-ietf-mls-pq-ciphersuites-09 §2.9](https://datatracker.ietf.org/doc/html/draft-ietf-mls-pq-ciphersuites-09#section-2.9) suite `0x0020` as an **experimental interoperability target**. It specifies ML-DSA-44 leaf signatures, SHA-384 and the [HPKE triple](messages.md#suite) shared with A2. Keep every MLS label, context, key schedule, KEM and signature input intact. MLS references and confirmed transcript hashes use all 48 bytes. Do not replace its leaf algorithm with ML-DSA-65. The application certifies that leaf separately.

[RFC 9420 §17.1](https://www.rfc-editor.org/rfc/rfc9420.html#section-17.1) requires implementation of a classical suite for conforming MLS clients. Never offer or select it for this profile or retry with an alternate suite. Check [local policy](transitions.md#local-policy) before and at release. Reject an unsupported combination. Disable chat when the exact pinned suite or required checks are unavailable.

### Device credentials

Each device generates a fresh, independent ML-DSA-44 **leaf signing key** for every new membership, a distinct MLS leaf encryption key, and a separate init key for every package. Never reuse keys or seeds across conversations, devices or roles. The device grants are ML-DSA-65. The following 3,503 bytes are the opaque identity in an [MLS basic credential](https://www.rfc-editor.org/rfc/rfc9420.html#section-5.3).

```
P = K[48] || 02 || 02 || I[48] || G[48] || H(leafSignaturePublicKey[1312])
credential = P || Sign65(device, D("mls-leaf") || P)
```

K selects the **device** signer, followed by C2 and I2. Resolve one unambiguous exact key from checked contact data. Require length, K and versions. Verify the original P with the last 3,309 bytes before interpreting I, G or the leaf digest. Require that exact I2 GrantDevice, signer, chat permission and raw leaf hash. A creator leaf needs the same binding. No G₀, document-only grant, Archive key or owner-as-device. Verify possession of the leaf key through the MLS signatures. Use pure ML-DSA-44 over serialized SignContent with the empty FIPS context for MLS signatures per [draft 09 §4](https://datatracker.ietf.org/doc/html/draft-ietf-mls-pq-ciphersuites-09#section-4). Check all leaf, package, lifetime, capability, path, reference, context, tree and confirmation rules using an MLS provider. Neither certificate alone authorizes entry.

Preserve the signing key, credential and endpoint during ordinary path refresh. Use fresh MLS encryption material. Replacing a device signer is a new grant and a fresh admission. Only [repair](reconnect.md#replace-a-stranded-leaf) replaces a leaf for an unchanged endpoint. No cloned leaf secret, in-place substitution of another grant, external join or recovered old ratchet. Reject duplicate endpoints, duplicate signature keys, key reuse across known owners and duplicate or impermissible MLS encryption keys. A bounded MLS decoder must run before MLS authentication. Isolate it from committed state and never interpret application data or update trust before authentication.

## Creation and permissions

Use [I2 conventions](history.md#binary-conventions). Choose 32 random bytes and 1–8 distinct administrator **owner IDs** in strictly increasing byte order. Include the creator. The initial kind is `00` for direct or `01` for group. A direct policy names exactly the two owners as administrators. For an initial group every named administrator must be in the agreed founding roster.

```
policy = 02 || 02 || initialKind[1] || random[32] || u8(count) || adminI[0] || ... || adminI[last]
groupID = H(D("mls-group") || policy)
point = u64(epoch) || confirmedTranscriptHash[48]
```

The first two bytes select C2 then I2. Require exactly `36 + 48*count` bytes. Distribute this immutable policy with every Welcome and recompute the group ID. Reject reuse of a live or closed ID except for a reserved [fresh rejoin](#return-after-removal). Group ID and local conversation survive expansion and ordinary repair. The policy names eligible administrators. An administrator acts only through a live leaf on the parent roster. Readmitting a named administrator restores that role and requires explicit confirmation. Changing the founding administrator list requires a separately approved group.

Use [private-use MLS extensions](https://www.rfc-editor.org/rfc/rfc9420.html#section-17.3). Every leaf advertises support for all three. Require them in `required_capabilities`. Require exactly one `0xF101` in GroupContext with data `02 || kind[1]`. The current kind starts at initialKind and can change once, only from direct to group at expansion. Types `0xF102` and `0xF103` occur only in signed KeyPackage extensions, one for an ordinary invitation and the other for repair. Reject duplicates, mismatched placements or omission of required values. Preserve RFC handling of unrelated noncritical extensions and GREASE. Never change the group policy, required capabilities or unrelated extensions in an expansion.

**Limits.** At most 256 nonblank leaves, eight per owner and 256 owners. Limit the ratchet tree to 256 leaf positions including blanks. At creation only the creator occupies epoch 0. No application data until a valid founding Commit. A group reduced to two stays a group. A direct chat reduced to one owner waits for the other. At least two owners and all [send checks](#who-may-send) are required for content. One remaining leaf may do necessary maintenance or authorized admissions. Never infer kind or authority from a local title or the number of phones.

## Invitations and joining

An invitation names the exact devices that will receive future content. A phone can accept its own invitation without receiving any chat history. To add another device make a separate invitation. Use one private verified handoff per target, either an independently authenticated exchange or the controls in a separate healthy, personally verified direct conversation between the initiating and target endpoints. When both endpoints belong to one owner, use private device pairing. A site claim or introduction cannot bootstrap this decision.

```
roster = u16(n) || E[0] || ... || E[n-1]
offer  = 02 || intent[1] || nonce[32] || u16(policyBytes) || policy || base[56] ||
         initiatorE[96] || committerE[96] || targetE[96] || roster
binding = 02 || intent[1] || nonce[32] || H(D("invite") || offer)
```

Use 1–256 unique endpoints in strictly increasing byte order, full byte comparison. Every endpoint in an offer is in its **resulting** roster. Check owner and grant limits. Nonce is fresh and random per target. For formation use `base = 0^56` as a sentinel, never an MLS transcript. For all other intents base is the exact installed parent point. The initiator is the committer except for expansion. The target is always distinct from both. Each signed KeyPackage contains exactly the 82 binding bytes in `0xF102`. The nonce and intent there let an existing member reconstruct offer from the policy, parent, authenticated senders, package and resulting roster. Check every byte including all grants.

| Intent | Agreement |
| --- | --- |
| `00` Form direct | One creator and one device of the other owner. Exact direct policy. |
| `01` Form group | One device per initial owner including creator. Same policy and full roster across invitations. |
| `02` Admit person | Group administrator adds one device of a new or explicitly readmitted person. |
| `03` Admit device | Add exactly one new G of a present owner, or restore a missing named direct owner. Permissions below. |
| `04` Expand | First direct owner proposes, the other commits, one new person joins. |

1. **Agree.** Check the exact contacts, administrators, kind, parent, device list and expected committer. Get permission before sharing a roster. The target confirms the specific offer and generates its own fresh KeyPackage with this binding. For offline direct formation Bob may choose the fresh direct policy in advance with Alice as named creator and initiator. Send the agreed offer and package to Alice privately. Confirm the full KeyPackageRef independently if the handoff cannot authenticate it. The binding restricts use. It cannot make a copied package secret.
2. **Reserve once.** Before sharing, persist the offer, package reference and local private material on the target. Reserve the same reference for one operation at the initiator and committer. At most seven days from creation for that package only. Validate lifetime and trustworthy time on issuance, use and joining. A clock problem blocks new invitations. It never expires an identity or established chat. Cancel and erase unused secrets on refusal, abandonment, expiry or authorization loss. Keep tombstones and exclude live state from backups. If a Commit may have escaped, resolve it before retry. Never reuse a reference, including on a different branch.
3. **Admit.** Validate intent, permission and the exact reserved package. Compare offer to the resulting roster and binding, including each package in a founding batch. A changed parent, audience, role, device or committer needs a fresh reservation. Include a fresh UpdatePath. No Welcome may leave until the matching Commit is locally installed. Send one Welcome per intended device, with the authenticated ratchet tree in GroupInfo, founding policy, needed contact bundles and original reservation context.
4. **Join.** Require the target's unused reservation, accepted audience and intended own leaf. Check package reference, authenticated GroupInfo signer **endpoint**, policy hash, kind, suite, required capabilities, confirmation, tree, credentials, exact resulting roster and expected epoch (1 at formation, otherwise base epoch plus one). A joiner cannot independently prove the past from a Welcome. Incumbents verify the transition and consent. Never silently accept a different audience. Atomically consume and erase the init secret, install durable state and mark a visible join boundary before releasing content. Reject duplicate joins. No automatic backfill or recovery of earlier keys.

**If admission is interrupted.** A signed package, an installed Add and a delivered Welcome are three different facts. Before local installation, abandon a stale request and erase its unsubmitted material. After a possible submission, reconcile that exact Commit first. Once installed, count the new leaf as having access, even when delivery is uncertain. Retry only an identical Welcome while its reservation, point, audience, eligibility and lifetime are still valid. Never release one after a conflicting withdrawal. Do not infer failure or remove a healthy device on a timeout. If the Welcome cannot be used, keep affected releases on hold until the target confirms a valid join and catches up under current policy, or an authorized removal excludes the stranded membership. This can require the owner to withdraw the grant or an administrator to remove the entire person. If neither is possible, require review. A replacement admission always needs fresh material.

### Starting a direct conversation

Compare both owners and relevant grants personally. Alice creates an epoch-0 group and commits the one agreed inline Add under intent `00`. Both founders become active. She can prepare encrypted messages and an attachment before Bob comes online if she already has that package. Persist Welcome and subsequent ciphertext for delivery in order. Without an unused package wait. No server is required, but a real handoff is. Bob checks and accepts before display.

### Starting a separate group

With intent `01`, choose a new policy and fresh group ID, even for an existing set of contacts. For example, Alice names herself and Bob administrators and invites Bob and Carol individually. Each confirms the same proposed roster with their own fresh nonce and leaf. Wait for every agreed package. The creator makes one epoch-0 Commit with exactly the inline Adds in endpoint order. A declined offer never authorizes a smaller audience. Start again on changed terms. Both private conversations remain independent. Never import their leaf keys, messages, approvals or timelines.

### Adding another device

A valid GrantDevice makes the new G eligible. It changes no roster. Require intent `03` and fresh acceptance by that endpoint. In a direct conversation either current owner can commit the Add for one of the two named people. In a group with a live administrator, a current administrator or a live sibling endpoint of the same already-present person can commit. The administrator need not be online. This deliberately lets an admitted person bring an owner-approved second device without waiting for an administrator. Every sender must review an unfamiliar device before sending. If the person has no leaf left in a group, require intent `02` and an administrator. A later device grant cannot undo an expulsion.

## Expanding a direct chat

1. Alice and Bob agree to show the proposed new audience to Carol. Start from a healthy direct parent with both owners. Show that expansion keeps the group ID and links the two stages. Carol approves intent `04` with Alice's exact proposing endpoint and Bob's exact committing endpoint. Verify her bound package.
2. Alice sends a standalone [MLS Add proposal](https://www.rfc-editor.org/rfc/rfc9420.html#section-12) for that package as a PrivateMessage. Require authenticated data `02 04`. Record the exact ProposalRef, sender, parent, package, resulting roster and kind. Pause ordinary sends. No Welcome yet.
3. Bob reviews and approves. His Commit contains precisely that Add by reference, then one inline GroupContextExtensions changing only `0xF101` kind to group, and a fresh path. Require different **I** values for proposal author and committer. Reject two sibling devices, substitutes, a changed parent, inline Add, other changes or a bare kind switch. The intended result keeps every incumbent device and adds one leaf for Carol. Any stale approval requires a new offer.
4. On local installation Bob releases the reserved Welcome. Carol checks the outcome. The original participants enforce both approvals. Carol cannot see the old private proposal from the Welcome. Protect the join boundary. Never transfer earlier text, quoted replies, previews, attachment keys or drafts to the enlarged audience. Disable the direct shortcut. Create a separate private chat for subsequent private messages.
5. To decline, close the pending epoch with an ordinary path refresh. The proposal confers no membership by itself. Destroy the abandoned reservation. A competing Commit can already have escaped. Check for [divergence](reconnect.md) before resuming.

## Removing access

There are two distinct actions. A mandatory removal of compromised devices is narrow enough for any remaining eligible member. Removing a person by choice requires group authority. No Commit may remove its own issuing leaf.

- **Withdraw a device.** Accept an independent verified contact extension ending a grant or retiring an owner, even if supplied on a different branch. Block relevant new operations and require removal in every affected chat. Any continuing, authorized endpoint can commit a Prune removing one or more of exactly those ineligible leaves, including the last device of a named administrator. Carry the signed owner evidence separately. Verify every target against the applicable history. Reject arbitrary removals or claims of local distrust as justification for Prune. A recipient missing proof holds the change and requests the contact, without reading or sending through an unverified successor. Process further necessary removals before releasing traffic.
- **Remove a person.** A live administrator in a group can Evict another owner by removing **all** of that owner's leaves together and cancelling outstanding invitations for that person. Target one or more whole owners. No partial removal, removal of the committing owner, or discretionary removal of the last administrator. A person requesting to leave needs another administrator to perform this Commit. Closing or discarding a local direct chat does not notify or erase the peer. Never expand a one-owner direct roster.
- **Uncertain authority.** A forked or locally blocked owner is grounds to pause. It is not a portable revocation. Require consistent evidence or discretionary removal by an eligible administrator if safe. Never accept new authority from a disputed key. Once a valid withdrawal is known, a superseded leaf cannot authorize a new change. Historical catch-up can check older steps without authorizing use. If no eligible committer survives, stop. If no administrator survives a mandatory removal, allow the Prune but suspend new content and ordinary admissions pending independent recovery. Never auto-promote a member.

Always use a fresh path and check the new roster. An excluded member can authenticate the parent and its own exclusion. It cannot confirm or install the new epoch. Aware peers stop sending immediately, including outbox retries and file releases. Unaware peers may still address an old roster. A withdrawal cannot recall past plaintext, old ciphertext, or a released Welcome. MLS recovers confidentiality for new traffic only under the [conditions in RFC 9420](https://www.rfc-editor.org/rfc/rfc9420.html#section-16.2).

### Return after removal

When one direct owner has no leaf, keep that conversation paused. Its surviving peer can admit a freshly authorized endpoint of the **same verified owner** by intent `03` after the old leaf is gone. In a group use the appropriate explicit invitation. For a device whose prior membership ended, require a fresh G and fresh package. A healthy sibling that was never removed does not need a new admission. Preserve closed-ID tombstones against unsolicited Welcomes. A fresh join of a previously known group requires an explicit return decision, independently checked current point, an authorized new invitation and absence of live local state for that ID. A closed conversation is never revived by an old invitation. [Repair](reconnect.md#replace-a-stranded-leaf) has a separate same-endpoint path. A replacement **owner** may never occupy the former owner's direct role.

## Concurrent group changes

Any eligible administrator can act. No assigned leader, required sequencer, election or quiet interval. [RFC 9420 §14](https://www.rfc-editor.org/rfc/rfc9420.html#section-14) leaves the application a choice of ordering policy. The following is a proposal for honest peers that eventually exchange evidence. It offers no global finality, guarantee against malicious withholding or automatic progress under every failure.

### What can compete

Require MLS member signatures by an authenticated parent leaf. Use two bytes `02 || change` of MLS authenticated data for Commits. This reveals the change class to observers. Each row requires a fresh path with unchanged committer endpoint, credential and leaf signing key. Inline Removes are ordered by ascending parent leaf index. Include nothing else. Process each exact MLS proposal list under RFC 9420.

| Change | Priority | Valid shape and author |
| --- | ---: | --- |
| `01` Evict | 1 | Group administrator. Inline Removes of whole people. |
| `02` Prune | 2 | Any continuing eligible endpoint. Inline Removes with verified owner withdrawals. |
| `03` Admit | 3 | Only inline Adds per intents `00` through `03`. A batch only at formation. |
| `04` Expand | 3 | A different owner commits the referenced Add and kind change [above](#expanding-a-direct-chat). |
| `05` Refresh | 4 | Any eligible endpoint. Path only, no proposals. |
| `06` Repair | 4 | Continuing sponsor. Exactly one inline Remove then one specially bound inline Add of the **same endpoint**. |

Intents are inside package bindings. Change codes are in Commit authenticated data. They are separate namespaces. No mixed changes outside these shapes, other standalone proposals, external joins, resumption, PSKs or reinitialization in C2. Epoch 0 permits only the corresponding founding operation by the creator. Skip no mandatory MLS validations.

### Choosing one successor

1. **Prepare.** Catch up first. Serialize submissions and installation per group. Identify a parent by group ID and point, retaining its exact verified MLS context. At most one distinct Commit per **endpoint** per parent, including after a crash. Persist immutable bytes, consumed sender generation, private candidate state and any withheld Welcome before distributing the Commit. Retry identical bytes only. A different grant of the same owner can independently submit. Local generation is not installation.
2. **Verify.** Pause sends and releases. Check every complete candidate already available in this atomic import batch, including parent, author, operation, referenced proposal, package binding, authority, path and result. Remaining members verify confirmation. Suppress exact duplicates. Ignore invalid noise. An authenticated change with missing evidence holds dependent work until resolved. Do not wait for imaginary competing messages. An authenticated proposal holds application sends until an epoch change. A valid withdrawal discovered during processing is a separate durable obligation.
3. **Choose.** Among eligible siblings take the lowest priority number, then lexicographically least full endpoint `(I,G)`. Different authenticated Commits from the same endpoint and parent, or contradictory confirmation evidence, require review. Never break that tie by arrival, timestamp or a hash of the candidate. Never mix proposals across competing Commits or install two successors. A losing Evict creates a person-removal obligation. A withdrawn device remains ineligible on every branch. Apply [reconciliation](reconnect.md#decide-and-reconcile) to known losing actions before sends.
4. **Install.** Atomically recheck the snapshot and local blocks. Record the decision and [public verification evidence](reconnect.md#evidence-without-old-secrets), advance state, cancel stale approvals and erase old secrets and losing candidate state. Release a matching Welcome only from the accepted author and only when the reservation and resulting audience remain eligible. Never release a losing Welcome. An already released Welcome cannot be recalled. Resolve [unsafe outstanding additions](#invitations-and-joining) before sending.
5. **Reassess.** Re-evaluate outstanding removal intent against the surviving roster. A losing Add needs new consent and a fresh package. A losing refresh supplied no recovery. Never resend plaintext, reuse a consumed reservation or roll back for a late contender. Use [same-group reconciliation](reconnect.md) on learning of a divergent installed history. Persist unresolved actions across restarts.

A path refresh contributes fresh material from its author only. Encourage regular refresh during use and after suspected temporary exposure. Recovery needs uncompromised fresh contributions by affected leaves or their removal and actual erasure. There is no bounded recovery time.

## Who may send

- Require exact, live, undisputed, locally permitted authorization for **every** endpoint in the installed audience, including siblings. Compare both owners and each relevant grant personally for direct chat. For groups, permit explicit group-only review of a new endpoint. Verify the complete owner history, display its checkpoint and bind the decision to group ID, C2, I2, I, exact R, G and device key. Mark the person as unverified unless directly compared. Never override a conflicting pin or a withdrawal or treat review as a personal comparison.
- A new device never inherits the group's or a sibling's approvals. A group-only review is local. It cannot authorize another conversation, a contact replacement or an Archive recipient. Show every newly admitted device, even when the person count is unchanged. Review the new audience before sending. Independent grants on Alice's sigchain do not force re-admission of her phone.
- Require both named owners for direct chat, at least two owners and a live administrator for group content, and no unresolved withdrawal, fork, grant, proposal, pending change, missing evidence, policy change or recovery gap affecting the operation. A technical MLS installation alone does not clear these checks. Permit only narrowly necessary validation, catch-up and remediation while on hold.
- When verifying an earlier handshake during catch-up, check the relevant historical grant, evidence and cryptographic transition. Never reauthorize an expired package, release skipped content through a now-revoked leaf, lower a checkpoint, bypass current policy or treat a signature as proof of time. If the provider cannot safely process the intervening steps, hold for recovery.

## Ordering and offline delivery

Exchange a complete MLSMessage over a selected transport or as a file. Use `mls_private_message` for applications, expansion proposals and Commits, `mls_welcome` for joining and `mls_key_package` for standalone packages. Bound every input before decoding. No nested wrappers or trailing bytes. Exchange policy, offers, contact bundles and encrypted blobs separately. A queue or relay may observe timing, sizes and routes, delay, replay or suppress objects. There is no required service. Without a route to the other devices delivery cannot occur.

- **Send.** Pin the group ID, point, current kind, exact sorted audience, sending E and local policy revisions to the operation. Recheck before releasing any bytes or retrying. Encrypt once. Persist the next MLS generation and immutable ciphertext atomically. Copy the same bytes to every other device, including the sender's admitted siblings. Deduplicate transport by `H(D("mls-item") || MLSMessage)` and track handoff per device. Never infer remote acceptance.
- **Receive.** Stage group, epoch, replay, generation, MLS authentication, membership and application checks. Never accept a sender identity from a transport label. Consume an authenticated application generation even for invalid content. Commit replay state and secret erasure before display. Never retain sent keys to decrypt echoes. No global application message order is promised.
- **Catch up.** Exchange missing handshakes in epoch order, proposals before referring Commits. Process available earlier content first, then erase superseded secrets. Late messages can be lost. Future-epoch objects wait. Never load an old backup, merge ratchets or request a peer's live state. On gaps compare points and [recover](reconnect.md). An uncertain durable update disables sending.
- **Audience change.** Invalidate old drafts' send approvals, queued retries and pending file releases. No automatic quoting across an admission or transfer of pre-join attachments. A deliberate new send needs fresh approval, ID, keys and generation. Never fall back to Archive or many individual sends.

## Content and limits

Application payload is `02 || type[1] || messageID[32] || body` with empty MLS authenticated data. Use fresh random IDs and deduplicate by group, endpoint and ID within the authenticated lineage. Reject unknown types, malformed bodies and extra bytes.

| Type | Body and meaning |
| --- | --- |
| `01` Text | 1–65,535 bytes of plain UTF-8. |
| `02` Reply | 32-byte referenced message ID then text under the same bound. Missing, ambiguous and pre-join references are unavailable. |
| `03` Leave request | Empty. Group only. Ask another administrator to remove the sender's whole identity. |
| `04` Attachment | Remaining 96 bytes of a [130-byte descriptor](messages.md#descriptor-and-object). |
| `05` Offer | Exactly one offer from [above](#invitations-and-joining). Existing independent direct channel only. |
| `06` Acceptance | Offer nonce (32 bytes) then a raw MLS KeyPackage through EOF. Same independent direct channel, exact target endpoint and matching binding. |
| `07` Reconnect | One [private control part](reconnect.md#peer-exchange) on a different verified direct channel. |

`Hello, group!` makes a 47-byte text frame before MLS. Receivers for whom a private control is not intended must ignore it. All leaves in its carrying direct conversation can read it. If that is inappropriate, use an independent private handoff to the exact peer. Never put a secret, route or filename into MLS authenticated data.

Limit application frames to 128 KiB, packages to 64 KiB and handshake, Welcome and tree objects individually to 16 MiB. Bound aggregate candidate staging and evidence to 256 MiB each per group, local encrypted outbox to 256 MiB excluding attachments, out-of-order items to 64 or 8 MiB, generation skips to 128 per sender and 1,024 per group. Erase skipped keys at the epoch boundary or within 24 hours, whichever comes first. Keep live state and pending secrets device-bound, encrypted and out of backups. Pause and surface missing evidence or overflow. Never choose from a partial batch.

## Release gate

Require two independent implementations of this exact suite and the application rules. Exercise 2, 32 and 256 leaves, repeated sparse trees, offline Welcome and expiry, lost last device, direct return, expansion across sibling devices, a refused invitation, administrator loss, simultaneous removals, partition repair, stale retries, attachment expiry and interrupted storage. Demonstrate that a revoked leaf cannot recover new traffic and a newly admitted one cannot obtain earlier keys. Measure bandwidth, catch-up and evidence limits. [Fixtures](conformance/README.md) check bindings and policy outside MLS. They do not implement TreeKEM, demonstrate live convergence or validate erasure.
