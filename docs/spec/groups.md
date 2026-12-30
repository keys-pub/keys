# Conversations, people and devices

**Keys.pub Protocol 2 · Chat 02 (C2) · design draft.** Use one [Messaging Layer Security](https://www.rfc-editor.org/rfc/rfc9420.html) (MLS) group for a direct conversation or a group chat. A **person** is one pinned owner I for purposes of this conversation. A **device** is an endpoint `E = I[48] || G[48]` authorized by an owner-signed [private Device certificate G](devices.md#private-permissions) with the chat right. A **leaf** is one such endpoint's cryptographic position in this conversation. Each device holds separate MLS secrets and has a different leaf in every conversation. One owner may have several leaves and still has one voice in personal consent.

This counts verified identities. No decentralized rule can prove that two independently presented owners are different human beings. [RFC 9750 §§6.1 and 6.7](https://www.rfc-editor.org/rfc/rfc9750.html#section-6.1) describes this division between MLS and the application. The contact establishes R. A separate certificate binds the device. A Commit changes membership. A local decision controls who may receive the next message.

## From one key to a group

Alice and Bob start with [one owner key each](history.md#start-with-one-key). To chat, each privately authorizes a local signer for chat. This requires no second physical device, Archive key or additional sigchain. Separating the owner in advance makes it possible to withdraw this first device later. The owner never signs chat traffic.

| Example action | People | Admitted devices after the Commit |
| --- | ---: | --- |
| Alice creates a direct group and adds Bob at epoch 1 | 2 | Alice's Mac and Bob's laptop |
| Alice privately enrolls her phone | 2 | Same two at epoch 1 |
| Admit her phone at epoch 2 | 2 | Alice's Mac, her phone and Bob's laptop |
| Alice privately withdraws the Mac and her phone removes its leaf at epoch 3 | 2 | Alice's phone and Bob's laptop |
| Alice proposes Carol and Bob commits the expansion at epoch 4 | 3 | Alice's phone, Bob's laptop and Carol's tablet |

The example assumes no intervening Commits. Each new member receives only the joining epoch onward. To keep the original private conversation open use a [separate group](#starting-a-separate-group). [Check the example bytes](conformance/README.md). The MLS transcript and retained signed changes serve as the conversation's private membership history. There is no additional group sigchain. No public owner entry records any of these steps. Members see the admitted endpoints, including siblings. A repeated G links that device across groups for readers who see it. Restrict offers, packages, rosters, credentials and retained membership evidence to authorized readers.

## Cryptographic profile

C2 allows only I2 contacts. Use MLS 1.0 [RFC 9420](https://www.rfc-editor.org/rfc/rfc9420.html) with [draft-ietf-mls-pq-ciphersuites-09 §2.9](https://datatracker.ietf.org/doc/html/draft-ietf-mls-pq-ciphersuites-09#section-2.9) suite `0x0020` as an **experimental interoperability target**. It specifies ML-DSA-44 leaf signatures, SHA-384 and the [HPKE triple](messages.md#suite) shared with A2. Keep every MLS label, context, key schedule, KEM and signature input intact. MLS references and confirmed transcript hashes use all 48 bytes. Do not replace its leaf algorithm with ML-DSA-65. The application certifies that leaf separately.

[RFC 9420 §17.1](https://www.rfc-editor.org/rfc/rfc9420.html#section-17.1) requires implementation of a classical suite for conforming MLS clients. Never offer or select it for this profile or retry with an alternate suite. Check [local policy](transitions.md#local-policy) before and at release. Reject an unsupported combination. Disable chat when the exact pinned suite or required checks are unavailable.

### Device credentials

Each device generates a fresh, independent ML-DSA-44 **leaf signing key** for every new membership, a distinct MLS leaf encryption key, and a separate init key for every package. Never reuse keys or seeds across conversations, devices or roles. Each device signer and the owner signature on its private grant use ML-DSA-65. The following 3,503 bytes are the opaque identity in an [MLS basic credential](https://www.rfc-editor.org/rfc/rfc9420.html#section-5.3).

```
P = K[48] || 02 || 02 || I[48] || G[48] || H(leafSignaturePublicKey[1312])
credential = P || Sign65(device, D("mls-leaf") || P)
```

K selects the **device** signer, followed by C2 and I2. Resolve one unambiguous exact key from independently verified private certificate data for the expected owner. Require length, K and versions. Verify the original P with the last 3,309 bytes before interpreting I, G or the leaf digest. Require the exact I, private G, signer, chat right and raw leaf hash. Reject unknown or withdrawn authority for new use. A creator leaf needs the same binding. No G₀, document-only grant, Archive key or owner-as-device. Verify possession of the leaf key through the MLS signatures. Require the [hedged signing path](history.md#signing-provider-contract). Use pure ML-DSA-44 over serialized SignContent with the empty FIPS context for MLS signatures per [draft 09 §4](https://datatracker.ietf.org/doc/html/draft-ietf-mls-pq-ciphersuites-09#section-4). Check all leaf, package, lifetime, capability, path, reference, context, tree and confirmation rules using an MLS provider. Neither certificate alone authorizes entry.

Preserve the signing key, credential and endpoint during ordinary path refresh. Use fresh MLS encryption material. Replacing a device signer is a new grant and a fresh admission. Only [repair](reconnect.md#replace-a-stranded-leaf) replaces the leaf signing key for an unchanged **continuing** membership. No cloned leaf secret, in-place substitution of another grant, external join or recovered old ratchet. Reject duplicate endpoints, duplicate signature keys, key reuse across known owners and duplicate or impermissible MLS encryption keys. A bounded MLS decoder must run before MLS authentication. Isolate it from committed state and never interpret application data or update trust before authentication.

## Creation and permissions

Use [I2 conventions](history.md#binary-conventions). Choose 32 random bytes and 1–8 distinct administrator **owner IDs** in strictly increasing byte order. Include the creator. The initial kind is `00` for direct or `01` for group. A direct policy names exactly the two owners as administrators. For an initial group every named administrator must be in the agreed founding roster.

```
policy = 02 || 02 || initialKind[1] || random[32] || u8(count) || adminI[0] || ... || adminI[last]
groupID = H(D("mls-group") || policy)
point = u64(epoch) || confirmedTranscriptHash[48]
```

The first two bytes select C2 then I2. Require exactly `36 + 48*count` bytes. Distribute this immutable policy with every Welcome and recompute the group ID. Reject reuse of a live or closed ID except for a reserved [fresh rejoin](#return-after-removal). Group ID and local conversation survive expansion and ordinary repair. The policy names eligible administrators. An administrator acts only through a live leaf on the parent roster. Readmitting a named administrator restores that role and requires explicit confirmation. Changing the founding administrator list requires a separately approved group.

**Before creating a group**, show who could admit a replacement if the creator lost every admitted device today. Offer a second independently trusted founding administrator. Alternatively admit a separately held backup device of an administrator after formation. Both choices confer real administrative powers. Require deliberate consent and warn when only one device can administer the group. Never automatically grant a role or enroll a device. Reassess this warning after every change. If all administrators lose their last leaf, survivors can still Prune but cannot promote themselves or admit a replacement. With no permitted path back, verify a fresh group independently. Direct chats keep their separate two-owner return rule.

Use two private-use MLS extensions. Every leaf advertises both. Require both in `required_capabilities`. Require exactly one `0xF101` in GroupContext with data `02 || kind[1]`. The current kind starts at initialKind and can change once, only from direct to group at expansion. Every KeyPackage carries exactly one signed `0xF102` binding to the approved offer, including for Repair. No other C2 package binding or legacy decoder. Reject duplicates, mismatched placements and missing values. Preserve RFC handling of unrelated noncritical extensions and GREASE. Never change the group policy, required capabilities or unrelated extensions in an expansion.

**Limits.** At most 256 nonblank leaves, eight per owner and 256 owners. Limit the ratchet tree to 256 leaf positions including blanks. At creation only the creator occupies epoch 0. No application data until a valid founding Commit. A group reduced to two stays a group. A direct chat reduced to one owner waits for the other. At least two owners and all [send checks](#who-may-send) are required for content. While one founder is absent allow a Prune, a path-only Refresh, an otherwise eligible intent `05` Repair preserving the entire remaining roster within the named pair, or intent `03` restoring the missing founder. Repair requires distinct continuing sponsor and target endpoints. No further expansion, new sibling or content during that pause. Recheck the full tree before inviting the other founder. Never infer kind or authority from a local title or the number of phones.

## Invitations and joining

An invitation names the exact devices that will receive future content. A phone can accept its own invitation without receiving any chat history. To add another device make a separate invitation. Use one private verified handoff per target, either an independently authenticated exchange or the controls in a separate healthy, personally verified direct conversation between the initiating and target endpoints. When both endpoints belong to one owner, use private device pairing. A site claim or introduction cannot bootstrap this decision.

```
roster = u16(n) || E[0] || ... || E[n-1]
offer  = 02 || intent[1] || nonce[32] || u16(policyBytes) || policy || base[56] || resultKind[1] ||
         initiatorE[96] || committerE[96] || targetE[96] || roster || suffix
suffix = empty for intents 00–04, replacementSet for 05
replacementSet = u16(k) || E[0] || ... || E[k-1]
binding = 02 || intent[1] || nonce[32] || H(D("invite") || offer)
```

Use 1–256 unique endpoints in strictly increasing byte order, full byte comparison. Every endpoint in an offer is in its **resulting** roster. Check roster limits on this group. Do not request a person’s unrelated certificates. Nonce is fresh and random per target. For formation use `base = 0^56` as a sentinel, never an MLS transcript. For all other intents base is the exact installed parent point. Bind the current **result** explicitly. Require `resultKind` equal to initialKind at formation, `01` for expansion and the authenticated parent kind otherwise. Check it against the joined GroupContext. A group that returns to its original two people is still a group. The initiator is the committer except for expansion. The target is always distinct from both. Each signed KeyPackage contains exactly the 82 binding bytes in `0xF102`. The nonce and intent there let an existing member reconstruct offer from the policy, parent, authenticated senders, package and resulting roster. Check every byte including all grants.

For intent `05` only, the sponsor is both initiator and committer, and the target is an existing member. Use the target’s fresh exchange ID as its nonce. Require the unchanged complete roster and a strictly increasing list of 1–255 distinct endpoints to replace, all present at this exact parent, including the target and excluding the sponsor. Recover the old leaves and membership instances from that verified parent. Reject ambiguity. Every target signs for the **same entire list** with its own nonce. The roster alone would not distinguish replacing one device from replacing two. Reconstruct the list from the actual removed endpoints when checking the Commit. No list, even an empty count, follows any other intent. Apply the separate [recovery conditions](reconnect.md#replace-a-stranded-leaf) before requesting or using a package.

| Intent | Agreement |
| --- | --- |
| `00` Form direct | One creator and one device of the other owner. Exact direct policy. |
| `01` Form group | One device per initial owner including creator. Same policy and full roster across invitations. |
| `02` Admit person | Group administrator adds one device of a new or explicitly readmitted person. |
| `03` Admit device | Admit one absent endpoint of a present owner, or restore a missing named direct owner. Permissions below. |
| `04` Expand | First direct owner proposes, the other commits, one new person joins. |
| `05` Repair | Continuing sponsor replaces precisely the listed uninterrupted endpoints. No change to authority. |

### Check the whole tree before inviting

A KeyPackage can be used for one admission. A leaf created from it can outlast the package. Its first ordinary Commit with an UpdatePath replaces that device’s original leaf. It is the **device whose leaf needs updating** that must perform the Refresh. Another member's Refresh cannot do it for them.

- Encode absolute Unix seconds. For every package-origin leaf require `0 < not_after − not_before ≤ 604800` using checked arithmetic, including any allowance for clock skew. Require `not_before ≤ now < not_after` at issuance and new use, and on joining for every lifetime-bearing leaf in the resulting tree. Never extend the end locally. A one-hour backdate leaves at most 601,200 seconds after issue. Do not assume a library constructor takes the total interval. Follow [RFC 9420 §§7.2–7.3](https://www.rfc-editor.org/rfc/rfc9420.html#section-7.3).
- For an operation that adds or replaces a leaf, inspect the prospective tree before collecting packages (check planned replacements together), including any surviving KeyPackage lifetimes. Check again before creating the admission Commit, installing the **local** candidate, releasing or retrying a Welcome. Require a trustworthy clock. Check the actual resulting tree, all new packages, each surviving leaf with a lifetime and the remaining delivery window. The earliest applicable end bounds the handoff. Count the committer's new path leaf and exclude leaves actually being replaced or removed. Do not invent a lifetime for a Commit leaf. This extra admission check never prevents a path-only Refresh or an authorized removal with no Add. Apply all ordinary MLS validation requirements.
- If a continuing leaf needs renewal, have that device issue a normal [Refresh](#choosing-one-successor) first, then obtain new offers against the new point. Offer a Refresh at the next convenient use after joining. Avoid a simultaneous mandatory round of updates. While that device is offline, hold a blocked invitation and show whose leaf needs attention. No clock-based eviction, seven-day check-in or automatic expiry of established conversations.
- A delayed **already committed** change is historical catch-up, not a fresh authorization. Apply [the catch-up rules](#who-may-send). Never disable provider checks globally, rewrite old timestamps or reinstall a prior epoch. Expiry can still occur between a valid release and joining. Follow the interrupted-admission rule below.

### One reservation per operation

Keep one approved transition for the exact parent, change, evidence, intended roster and result. For each target link one durable reservation to it, even for a singleton. The purpose, group, parent, expected kind, exact roster, target, initiator and committer, package reference, nonce or exchange ID, applicable approvals and lifetime are immutable. For repair also record the verified endpoints, source and target points and applicable evidence. Bind every target to the same exact replacement set for a joint operation. Check the permission for that intent independently of the shared encoding.

| Local fact | Permitted action |
| --- | --- |
| Reserved, never submitted | Submit the exact reserved operation once. On cancellation erase unused secrets and retain consumed reference and ID. |
| Submission possible | Reconcile only that candidate after uncertainty or restart. Never infer failure from time or retry with a different package on the same reservation. |
| Installed by committer | A matching, still-authorized Welcome may leave. Keep a separate handoff record per recipient. Delivery does not establish a join. |
| Joining on target | Implement the durable join below from the first provider write. No second live instance. |
| Spent without installation | Never reload the package. Resolve the exact admission and require fresh material if replacement is eligible. |
| Old instance closed, proven unused package expired | Record cancellation before erasure. Require proof of both before [reconciliation](reconnect.md#interrupted-re-entry). |
| Joined on target | Return the durable result idempotently. Replays cannot recreate state. |
| Cancelled, obsolete, refused or expired | End release and erase unused secrets. Preserve the disposition, proof of possible installation and any removal or recovery obligation. |

These are facts held by different devices. No shared database or receipt service is assumed. Persist each transition before externally visible work. Apply [one release check](transitions.md#one-release-check) at every boundary. No retry changes the bytes. A changed point requires a new decision after resolving any possible previous submission.

### One acceptance frame

Use the same Offer and Acceptance for [all six intents](#invitations-and-joining). On a qualifying independent direct chat use application types `05` and `06`. For an independently authenticated confidential handoff or pairing, carry the same complete application frames. Bind the authenticated route to both exact endpoints. Get approval for disclosure to **every** reader of the carrier. Use a private handoff to the exact device if any other reader is ineligible.

```
acceptance = 02 || 06 || messageID[32] || nonce[32] || rawKeyPackage
```

The raw package is 1–65,536 bytes through EOF. The complete frame is 67–65,602 bytes. Never fragment it into Reconnect controls or wrap its package in another MLSMessage. For intent `05` the nonce is the requester's exchange ID. The sponsor is the initiator and committer. For expansion the initiator must pass the exact accepted package to the other owner's committer through the [referenced proposal](#expanding-a-direct-chat).

1. Ignore a frame intended for a different endpoint. On the receiving initiator require **one** live reservation matching the authenticated returning endpoint, local endpoint, approved route and nonce. Check consumed IDs before use. Reject ambiguity, supersession or a route change. Never try multiple reservations until a package fits. A prearranged direct start must first establish the exact agreed offer privately.
2. Check the original authorized offer, group, parent, policy, target, initiator, committer, intent, result kind, audience and replacement set against current local facts. Require the intent's own proof and approval. Validate the exact MLS package including the credential, signature, lifetime, unique keys and complete signed binding. A nonce only locates a request.
3. Atomically bind the package reference and exact bytes to this one reservation. A duplicate of the identical response can return its recorded disposition. A different response cannot overwrite it. A successful acceptance alone cannot install a change, grant access or release a Welcome. For replacement retain [Result and the independent evidence checks](reconnect.md#peer-exchange).

### Complete an invitation

1. **Agree.** Check the exact public contacts, relevant private grants and known withdrawals, administrators, kind, parent, device list and expected committer. Get permission before sharing a roster. The target confirms the specific offer and generates its own fresh KeyPackage with this binding. For offline direct formation Bob may choose the fresh direct policy in advance with Alice as named creator and initiator. Send the agreed offer and package to Alice privately. Confirm the full KeyPackageRef independently if the handoff cannot authenticate it. The binding restricts use. It cannot make a copied package secret.
2. **Reserve once.** Before sharing, persist the offer, package reference and local private material on the target. Reserve the same reference for one operation at the initiator and committer. Apply the [tree and lifetime checks](#check-the-whole-tree-before-inviting). A clock problem blocks new invitations. It never expires an identity or established chat. Cancel and erase unused secrets on refusal, abandonment, expiry or authorization loss. Keep tombstones and exclude live state from backups. If a Commit may have escaped, resolve it before retry. Never reuse a reference, including on a different branch.
3. **Admit.** Validate intent, permission and the exact reserved package. Compare offer to the resulting roster and binding, including each package in a founding batch. A changed parent, audience, role, device or committer needs a fresh reservation. Include a fresh UpdatePath. No Welcome may leave until the matching Commit is locally installed. Send one Welcome per intended device, with the authenticated ratchet tree in GroupInfo, founding policy and original reservation context. Supply the needed contacts and exact private evidence separately, subject to disclosure permission.
4. **Join.** Require the target's unused reservation, accepted audience and intended own leaf. Check package reference, authenticated GroupInfo signer **endpoint**, policy hash, kind, suite, required capabilities, confirmation, tree, credentials, exact resulting roster and expected epoch (1 at formation, otherwise base epoch plus one). A joiner cannot independently prove the past from a Welcome. Incumbents verify the transition and consent. Never silently accept a different audience. Atomically consume and erase the init secret, install durable state and mark a visible join boundary before releasing content. Reject duplicate joins. No automatic backfill or recovery of earlier keys.

**If admission is interrupted.** A signed package, an installed Add and a delivered Welcome are three different facts. Before local installation, abandon a stale request and erase its unsubmitted material. After a possible submission, reconcile that exact Commit first. Once installed, count the new leaf as having access, even when delivery is uncertain. Normal offline delivery needs no receipt. A known failure to join requires resolution. Retry only an identical Welcome while its reservation, point, audience, eligibility and lifetime are still valid. Never release one after a conflicting withdrawal. Do not infer failure or remove a healthy device on a timeout. If the Welcome cannot be used, keep affected releases on hold until the target confirms a valid join and catches up under current policy, or an authorized removal excludes the stranded membership. For a willing healthy target, use [explicit replacement](reconnect.md#replace-a-stranded-leaf) with the same uninterrupted grant and fresh keys. If no checked join, replacement or authorized removal is possible, hold for review. A replacement admission always needs fresh material.

### One durable join

Use the same operation for an initial Welcome, an ordinary return and a replacement. A provider can consume the package during **staging**, before it returns an installable group. For example, see [OpenMLS StagedWelcome](https://github.com/openmls/openmls/blob/b6ba93c45caede1161d2397e1d346b819ba53d1c/openmls/src/group/mls_group/creation.rs#L495-L518).

1. Serialize by group ID. Record the exact reservation, package reference, Welcome digest, expected result, required approvals and policy revisions durably **before** calling a consuming API. For same-ID recovery irreversibly close any old live instance first, with the pending operation recorded separately. Never roll that closure back. No duplicate live group. Follow [RFC 9420 §12.4.3.1](https://www.rfc-editor.org/rfc/rfc9420.html#section-12.4.3.1).
2. Cover all provider writes from the first staging call, private package use and erasure, checked group installation, membership boundary and reservation completion with one protected transaction or an equivalent recoverable journal. Recheck the [release decision](transitions.md#one-release-check) at installation. Until durable completion, expose no live group, plaintext or output.
3. On restart return an installed result once. A provably unused, still eligible package permits only the recorded operation. Mark consumption without installation **spent**. If the old instance was closed before first staging and the unused package expires, use the [distinct cancellation and erasure procedure](reconnect.md#interrupted-re-entry). Both terminal cases require private reconciliation and fresh approvals, never restaging. Uncertain installation, consumption, erasure or closure requires a hold. Never restore a secret from backup or sign another candidate for the same parent.

### Store a batch of Welcomes once

For one accepted Commit, [RFC 9420 §12.4.3.1](https://www.rfc-editor.org/rfc/rfc9420.html#section-12.4.3.1) permits a common encrypted GroupInfo with recipient-specific encrypted group secrets. Store the exact common ciphertext once, keyed by this candidate and kept private. Retain the immutable framing and exactly one encrypted slot keyed by each reserved KeyPackageRef. Require a bijection with intended recipients. Record each recipient's release status independently. If a provider supplies one combined Welcome, preserve the common vector byte for byte and encode each single-entry vector with its own correct TLS length. Check reconstructed messages before installation. Never transmit another recipient's slot. Never share secrets across Commits or re-encrypt on retry.

Charge unique retained bytes to the 256 MiB outbox, including the Commit if queued, the common vector once, every distinct slot, framing, queued references and metadata. Do not count links as free copies of untracked data. Pin separately bounded public contact, private permission and evidence records while referenced. Budget conservatively before creating the candidate and verify exact costs before persisting it. Stage one handoff at a time under the individual limits. Drop a shared object only after the last reference ends. Abort or hold the whole uninstalled batch on overflow. Do not silently reduce the audience.

In the 256-device example, 255 complete Welcomes of 2,189,349 bytes require 558,283,995 bytes. Retaining the 2,188,052-byte shared vector once takes 2,518,787 bytes for the Welcomes, before bookkeeping and the Commit. Each recipient still gets a full Welcome. Report the separate traffic estimate before large transfers. These sizes describe one encoding, never a decoder constant.

### Starting a direct conversation

Compare both owners and relevant grants personally. Alice creates an epoch-0 group and commits the one agreed inline Add under intent `00`. Both founders become active. She can prepare encrypted messages and an attachment before Bob comes online if she already has that package. Persist Welcome and subsequent ciphertext for delivery in order. Without an unused package wait. No server is required, but a real handoff is. Bob checks and accepts before display.

### Starting a separate group

With intent `01`, choose a new policy and fresh group ID, even for an existing set of contacts. For example, Alice names herself and Bob administrators and invites Bob and Carol individually. Each confirms the same proposed roster with their own fresh nonce and leaf. Wait for every agreed package. The creator makes one epoch-0 Commit with exactly the inline Adds in endpoint order. A declined offer never authorizes a smaller audience. Start again on changed terms. Both private conversations remain independent. Never import their leaf keys, messages, approvals or timelines.

### Adding another device

A live private Device certificate with chat rights makes G eligible without changing any roster. A [returning device](#return-after-removal) must pass the additional return checks. Require intent `03` and fresh acceptance by that endpoint. In a direct conversation either current owner can commit the Add for one of the two named people if **both** are represented afterward. A paused direct chat can add only the missing owner. In a group with a live administrator, a current administrator or a live sibling endpoint of the same already-present person can commit. The administrator need not be online. This deliberately lets an admitted person bring an owner-approved second device without waiting for an administrator. Every sender must review an unfamiliar device before sending. If the person has no leaf left in a group, require intent `02` and an administrator. A later device grant cannot undo an expulsion.

## Expanding a direct chat

1. Alice and Bob agree to show the proposed new audience to Carol. Start from a healthy direct parent with both owners. Show that expansion keeps the group ID and links the two stages. Carol approves intent `04` with Alice's exact proposing endpoint and Bob's exact committing endpoint. Verify her bound package.
2. Alice sends a standalone [MLS Add proposal](https://www.rfc-editor.org/rfc/rfc9420.html#section-12) for that package as a PrivateMessage. Require authenticated data `02 04`. Record the exact ProposalRef, sender, parent, package, resulting roster and kind. Pause ordinary sends. No Welcome yet.
3. Bob reviews and approves. His Commit contains precisely that Add by reference, then one inline GroupContextExtensions changing only `0xF101` kind to group, and a fresh path. Require different **I** values for proposal author and committer. Reject two sibling devices, substitutes, a changed parent, inline Add, other changes or a bare kind switch. The intended result keeps every incumbent device and adds one leaf for Carol. Any stale approval requires a new offer.
4. On local installation Bob releases the reserved Welcome. Carol checks the outcome. The original participants enforce both approvals. Carol cannot see the old private proposal from the Welcome. Protect the join boundary. Never transfer earlier text, quoted replies, previews, attachment keys or drafts to the enlarged audience. Disable the direct shortcut. Create a separate private chat for subsequent private messages.
5. To decline, close the pending epoch with an ordinary path refresh. The proposal confers no membership by itself. Destroy the abandoned reservation. A competing Commit can already have escaped. Check for [divergence](reconnect.md) before resuming.

## Removing access

There are two distinct actions. A mandatory removal of compromised devices is narrow enough for any remaining eligible member. Removing a person by choice requires group authority. No Commit may remove its own issuing leaf.

- **Withdraw a device.** Require a verified [private withdrawal](devices.md#private-permissions) of that exact G, or public retirement of its owner. It applies regardless of branch. Stop affected releases. Any continuing eligible endpoint may commit a Prune for one or more such leaves, even the last leaf of a named administrator. Derive a nonempty distinct set from the verified parent. Require an exact match to the approved targets and independent evidence for each. Distribute the signed proof privately, separately from the Commit. A contact alone cannot prove device withdrawal. Missing proof holds dependent work. Local suspicion never authorizes Prune. Finish all outstanding removals before sending.
- **Remove a person.** A live administrator in a group can Evict another owner by removing **all** of that owner's leaves together and cancelling outstanding invitations for that person. Target one or more whole owners. No partial removal, removal of the committing owner, or discretionary removal of the last administrator. A person requesting to leave needs another administrator to perform this Commit. Closing or discarding a local direct chat does not notify or erase the peer. Never expand a one-owner direct roster.
- **Uncertain authority.** A forked or locally blocked owner is grounds to pause. It is not a portable revocation. Require consistent evidence or discretionary removal by an eligible administrator if safe. Never accept new authority from a disputed key. Once a valid withdrawal is known, a superseded leaf cannot authorize a new change. Historical catch-up can check older steps without authorizing use. If no eligible committer survives, stop. If no administrator survives a mandatory removal, allow the Prune but suspend new content and ordinary admissions pending independent recovery. Never auto-promote a member.

Always use a fresh path and check the new roster. An excluded member can authenticate the parent and its own exclusion. It cannot confirm or install the new epoch. Aware peers stop sending immediately, including outbox retries and file releases. Unaware peers may still address an old roster. A withdrawal cannot recall past plaintext, old ciphertext, or a released Welcome. MLS recovers confidentiality for new traffic only under the [conditions in RFC 9420](https://www.rfc-editor.org/rfc/rfc9420.html#section-16.2).

### Return after removal

Track **membership** by group, endpoint and the point of the accepted admission. The creator starts at formation. A refresh or an authorized same-endpoint Repair continues that membership. Evict or Prune ends it. Retain its end point, completed removal decisions and closed reservations. A later Add starts a different membership even if its endpoint bytes are identical. Never carry over a prior leaf, package, review, history access or queued release.

A joining device learns the current roster from a Welcome. It may have no proof of the original admission of every incumbent. Record **admitted at P** only for an admission the device verified. For earlier incumbents record **present at P**, where P is the observer's first checked point with that member. Keep any known original admission. Never invent one, substitute a roster observation for it on the wire, or demand private pre-join history. A checked replacement carries the same membership forward. After a gap retain only provable coverage for disclosure. After a removal start a new membership on the next Add.

For [history exchange](reconnect.md#peer-exchange), intersect the verified intervals of the sender and all authorized readers on the actual path. Establish a common checked point and verify uninterrupted membership for each intervening transition through the current point. A known original admission does not authorize sharing before the observer joined. A missing interval, incomparable point or interrupted membership cannot be filled by comparing epoch numbers. A newer member can sponsor from a proven shared start when the applicable [recovery conditions](reconnect.md#replace-a-stranded-leaf) hold.

1. Verify the previous membership ended on the accepted history. Resolve withdrawals, disputed history and [competing removals](reconnect.md#decide-and-reconcile) first. A return requires a deliberate new decision on an independently checked current point and audience. Require absence of live local state for that group ID. Preserve old invitation and closed-ID tombstones.
2. If the same healthy device retains exclusive control of its original signer and the exact G remains active with chat rights, reuse that **grant only**. Require fresh authorization review, consent, an unused package and fresh leaf signing, leaf encryption and init keys. If the device was lost, copied, restored from backup, revoked or replaced, require a new signer and grant after any necessary withdrawal. A later grant cannot cancel a person-level removal.
3. A direct conversation missing an owner stays paused until the other owner admits a reviewed endpoint of that same verified owner under intent `03`. Never replace a direct owner. A group with **no** remaining leaf for that person requires an eligible administrator and intent `02`. Confirm restoration of any named administrator role. For a present person use [intent 03](#adding-another-device). Keep healthy siblings in place. Recheck the new audience before content.

An installed but undelivered membership is still present. Use the [bound replacement procedure](reconnect.md#replace-a-stranded-leaf) when eligible. Never call a return automatic repair.

## Concurrent group changes

Any eligible administrator can act. No assigned leader, required sequencer, election or quiet interval. [RFC 9420 §14](https://www.rfc-editor.org/rfc/rfc9420.html#section-14) leaves the application a choice of ordering policy. The following is a proposal for honest peers that eventually exchange evidence. It offers no global finality, guarantee against malicious withholding or automatic progress under every failure.

### What can compete

Require MLS member signatures by an authenticated parent leaf. Use two bytes `02 || change` of MLS authenticated data for Commits. This reveals the change class to observers. Each row requires a fresh path with unchanged committer endpoint, credential and leaf signing key. Inline Removes are ordered by ascending parent leaf index. Include nothing else. Preserve the exact authenticated list. Never sort received bytes. For Repair, match proposals by type and endpoint and apply removals before additions as required by [RFC 9420 §12.3](https://www.rfc-editor.org/rfc/rfc9420.html#section-12.3) regardless of list order. Other shapes retain their own order constraints.

| Change | Priority | Valid shape and author |
| --- | ---: | --- |
| `01` Evict | 1 | Group administrator. Inline Removes of whole people. |
| `02` Prune | 2 | Any continuing eligible endpoint. Inline Removes with private withdrawals or public retirement verified for every target. |
| `03` Admit | 3 | Only inline Adds per intents `00` through `03`. A batch only at formation. |
| `04` Expand | 3 | A different owner commits the referenced Add and kind change [above](#expanding-a-direct-chat). |
| `05` Refresh | 4 | Any eligible endpoint. Path only, no proposals. |
| `06` Repair | 4 | Continuing sponsor. Exactly one inline Remove and one inline intent `05` Add per listed endpoint. Same membership, fresh keys, no other proposals. |

Intents are inside package bindings. Change codes are in Commit authenticated data. They are separate namespaces. No mixed changes outside these shapes, other standalone proposals, external joins, resumption, PSKs or reinitialization in C2. Epoch 0 permits only the corresponding founding operation by the creator. Skip no mandatory MLS validations.

### Construct exactly the approved change

Use one typed construction path for all six rows. Keep one immutable approved change and derive the exact expected targets from the parent. Record each Welcome slot, eligibility, receipt status and retry separately. A successful join cannot clear another recipient’s hold. Under the group lock reserve the parent, author, change, exact result, ordered inline inputs, allowed reference list, packages and Welcome destinations **before signing**. Disable implicit proposal collection. Select no stored proposal except the exact approved expansion reference when expanding. Always force a fresh path. A declined expansion uses an empty proposal list and produces no Welcome, even when an Add is queued. [RFC 9420 §12.2](https://www.rfc-editor.org/rfc/rfc9420.html#section-12.2) permits application policy to select proposals.

Validate the complete staged output against the reservation, including authenticated data, proposal source, path, credentials, audience, kind and exact Welcome slots. Recheck before installation and release. If the provider signs an unexpected candidate, withhold everything, journal the attempt and hold that endpoint at that parent. Never trial-sign, clear the candidate and sign a different successor. A safe restart can resume only the reserved operation with its original committed bytes. If the provider cannot enforce these boundaries, disable the affected operation.

### Choosing one successor

1. **Prepare.** Catch up first. Delay signing maintenance until needed. Serialize submissions and installation per group. Identify a parent by group ID and point, retaining its exact verified MLS context. At most one distinct Commit per **endpoint** per parent, including after a crash. Persist immutable bytes, consumed sender generation, private candidate state, [membership evidence](reconnect.md#evidence-without-old-secrets) and any [withheld Welcomes](#store-a-batch-of-welcomes-once) before distributing the Commit. Retry identical bytes only. A different grant of the same owner can independently submit. Local generation is not installation.
2. **Verify.** Pause sends and releases. Check every complete candidate already available in this atomic import batch, including parent, author, operation, referenced proposal, package binding, authority, path and result. Remaining members verify confirmation. Suppress exact duplicates. Ignore invalid noise. An authenticated change with missing evidence holds dependent work until resolved. Do not wait for imaginary competing messages. An authenticated proposal holds application sends until an epoch change. A valid withdrawal discovered during processing is a separate durable obligation.
   - **Private Refresh only.** Before selection, when the only competition is a local path-only Refresh and another endpoint’s verified, independently confirmed installed Refresh on this same parent, the local endpoint may abandon its draft. Require exclusive durable proof it was never installed, handed off or exposed to a sender and can no longer leave through any queue, retry, copy or recovery. Persist cancellation and erase private output under the same lock. Keep the consumed generation and signing slot closed. No pending removal, missing proof, other contender or authority dispute may be suppressed. Otherwise retain ordinary selection. Silence and an empty outbox prove nothing.
3. **Choose.** Among eligible siblings take the lowest priority number, then lexicographically least full endpoint `(I,G)`. Different authenticated Commits from the same endpoint and parent, or contradictory confirmation evidence, require review. Never break that tie by arrival, timestamp or a hash of the candidate. Never mix proposals across competing Commits or install two successors. A losing Evict creates a person-removal obligation. A withdrawn device remains ineligible on every branch. Apply [reconciliation](reconnect.md#decide-and-reconcile) to known losing actions before sends.
4. **Install.** Atomically recheck the snapshot and local blocks. Before clearing candidates persist every verified Evict, including uninstalled siblings, in the [decision journal](reconnect.md#when-a-removal-is-complete). Record the decision and [public verification evidence](reconnect.md#evidence-without-old-secrets), advance state, cancel stale approvals and erase old secrets and losing candidate state. Return the selected Commit and its withheld outputs. **Selection never authorizes delivery.** Destroy the losing candidates' output material. Only the accepted author may submit each matching slot to the [final release check](transitions.md#one-release-check), including on retry. An already released Welcome cannot be recalled. Resolve [unsafe outstanding additions](#invitations-and-joining) before sending.
5. **Reassess.** Re-evaluate outstanding removal intent against the surviving roster. Offer a fresh invitation only for a genuinely lost eligible admission under [the planner rules](reconnect.md#decide-and-reconcile). A losing refresh supplied no recovery. Never resend plaintext, reuse a consumed reservation or roll back for a late contender. Use [same-group reconciliation](reconnect.md) on learning of a divergent installed history. Persist unresolved actions across restarts.

A path refresh contributes fresh material from its author only. Encourage regular refresh during use and after suspected temporary exposure. Recovery needs uncompromised fresh contributions by affected leaves or their removal and actual erasure. There is no bounded recovery time.

## Who may send

- Require exact, live, undisputed, locally permitted authorization for **every** endpoint in the installed audience, including siblings. Compare both owners and each relevant grant personally for direct chat. For groups, permit explicit group-only review of a new endpoint. Verify the complete public contact, exact private certificate and all relevant signed withdrawals. Show the checkpoint, rights and limits of freshness. Bind the decision to group ID, C2, I2, I, exact R, G and device key. Mark the person as unverified unless directly compared. Never override a conflicting pin or a withdrawal or treat review as a personal comparison.
- A new device never inherits the group's or a sibling's approvals. A group-only review is local. It cannot authorize another conversation, a contact replacement or an Archive recipient. Show every newly admitted device, even when the person count is unchanged. Review the new audience before sending. An unrelated private grant cannot change an existing membership.
- Under the final release lock count distinct owner IDs, including on every file handoff and retry. Require both named owners for direct chat, at least two owners and a live administrator for group content, and no unresolved withdrawal, fork, grant, proposal, pending change, missing evidence, policy change or recovery gap affecting the operation. A technical MLS installation alone does not clear these checks. Permit only narrowly necessary validation, catch-up and remediation while on hold. Evaluate an eligible [local save](messages.md#saving-after-a-group-change) separately.
- When verifying an earlier handshake during catch-up, check the relevant historical grant, evidence and cryptographic transition. Never reauthorize an expired package, release skipped content through a now-revoked leaf, lower a checkpoint, bypass current policy or treat a signature as proof of time. If the provider cannot safely process the intervening steps, hold for recovery.

## Ordering and offline delivery

Network pushes use [admission before data](delivery.md#when-to-use-d2). Apply limits before running an MLS provider, fetching a tree or package, opening a Welcome or creating a candidate. Bound aggregate work by sender, destination, group and service, including replays and refusals. An invitation, transport route, D2 ticket or receipt cannot consume or stand in for a group approval. The two uses of a reservation are independent. Expiring an upload never frees a used KeyPackage.

For a chat file, deliver the [authenticated descriptor](messages.md#send-and-receive) first. An approved encrypted spool can hold bytes while recipients sleep. The receiving application verifies the descriptor and authorizes the exact ciphertext before asking for it. Recheck every content release after Ready, including both named direct owners or the distinct-owner and administrator rules for a group. A recovery-only conversation cannot use an upload route to deliver new content.

Exchange a complete MLSMessage over a selected transport or as a file. Use `mls_private_message` for applications, expansion proposals and Commits, `mls_welcome` for joining and `mls_key_package` for standalone packages. Bound every input before decoding. No nested wrappers or trailing bytes. Exchange policy, offers, contact bundles, private permissions and encrypted blobs separately. Use confidential handoff for all sensitive material, including KeyPackages and private proofs. A relay needs no device directory. A queue or relay may observe timing, sizes and routes, delay, replay or suppress objects. There is no required service. Without a route to the other devices delivery cannot occur.

- **Send.** Pin the group ID, point, current kind, exact sorted audience, sending E and local policy revisions to the operation. Recheck before releasing any bytes or retrying. Encrypt once. Persist the next MLS generation and immutable ciphertext atomically. Copy the same bytes to every other device, including the sender's admitted siblings. Deduplicate transport by `H(D("mls-item") || MLSMessage)` and track handoff per device. Never infer remote acceptance.
- **Receive.** Stage group, epoch, replay, generation, MLS authentication, membership and application checks. Never accept a sender identity from a transport label. Consume an authenticated application generation even for invalid content. Commit replay state and secret erasure before display. Never retain sent keys to decrypt echoes. No global application message order is promised.
- **Catch up.** Exchange missing handshakes in epoch order, proposals before referring Commits. Process available earlier content first, then erase superseded secrets. Late messages can be lost. Future-epoch objects wait. Never load an old backup, merge ratchets or request a peer's live state. On gaps compare points and [recover](reconnect.md). An uncertain durable update disables sending.
- **Audience change.** Invalidate old drafts' send approvals, queued application retries and outgoing file releases. Apply the [separate local save decision](messages.md#saving-after-a-group-change) to a file already received. No automatic quoting across an admission or transfer of pre-join attachments. A deliberate new send needs fresh approval, ID, keys and generation. Never fall back to Archive or many individual sends.

## Content and limits

Application payload is `02 || type[1] || messageID[32] || body` with empty MLS authenticated data. Use fresh random IDs and deduplicate by group, endpoint and ID within the authenticated lineage. Reject unknown types, malformed bodies and extra bytes.

| Type | Body and meaning |
| --- | --- |
| `01` Text | 1–65,535 bytes of plain UTF-8. |
| `02` Reply | 32-byte referenced message ID then text under the same bound. Missing, ambiguous and pre-join references are unavailable. |
| `03` Leave request | Empty. Group only. Ask another administrator to remove the sender's whole identity. |
| `04` Attachment | Remaining 96 bytes of a [130-byte descriptor](messages.md#descriptor-and-object). |
| `05` Offer | One complete [offer](#invitations-and-joining) over an approved independent route. |
| `06` Acceptance | Offer nonce (32 bytes) then one raw MLS KeyPackage through EOF. Follow [one acceptance frame](#one-acceptance-frame) for every intent. |
| `07` Reconnect | One [private control part](reconnect.md#peer-exchange) on a different verified direct channel. |

`Hello, group!` makes a 47-byte text frame before MLS. Receivers for whom a private control is not intended must ignore it. All leaves in its carrying direct conversation can read it. If that is inappropriate, use an independent private handoff to the exact peer. Never put a secret, route or filename into MLS authenticated data.

Limit application frames to 128 KiB, packages to 64 KiB and handshake, Welcome and tree objects individually to 16 MiB. Bound aggregate candidate staging and evidence to 256 MiB each per group, local encrypted outbox to 256 MiB of [unique retained data](#store-a-batch-of-welcomes-once) excluding attachment blobs, out-of-order items to 64 or 8 MiB, whichever comes first. Apply the separate bounds below to skipped generations. Keep live state and pending secrets device-bound, encrypted and out of backups. Pause and surface missing evidence or overflow. Never choose from a partial batch.

### Delayed generations

Use the same bounds at creation, join, replacement and reload. Count a sending leaf's [application and handshake ratchets](https://www.rfc-editor.org/rfc/rfc9420.html#section-15.2) separately for advancement and together for storage. Never use a transport sequence as an MLS generation.

- **Advance.** For the next expected generation n and a received g ≥ n, require `g − n ≤ 128` with checked arithmetic. The gap counts the earlier undelivered generations. From n = 0, receiving 128 is within the limit, 129 is outside it. A rejected jump cannot consume state. Seek the missing items or catch up first. A gap grants no replacement authority.
- **Retain.** A skipped generation is eligible only among the 128 positions immediately preceding the highest consumed generation on that ratchet. Keep at most 128 unused skipped keys per sending leaf across both ratchets and 1,024 total per group. Count keys, excluding consumed slots. Check projected totals before committing a jump. On overflow keep the previous state, report the gap and permit in-order delivery. Never undo an earlier deletion. A late generation needs a still-retained key and passes normal validation once.
- **Erase.** Remove each key at consumption, window exit, epoch change or 86,400 seconds from first derivation, whichever comes first. No clock reset on reload. Schedule deletion while running and purge before any use after sleep or restart. Discard unverifiable retained keys on uncertain time or rollback. If current state is uncertain, stop. Bound temporary provider state as well as persisted keys.

The [OpenMLS example](conformance/mls/delivery.rs) sets a forward limit of 128 and a reorder window of 129 because this provider counts the consumed highest position. These settings cannot enforce combined budgets or time-based deletion. Require a provider and storage integration that can enforce them before enabling delayed delivery.

## Release gate

Require two independent implementations of this exact suite and the application rules. Exercise 2, 32 and 256 leaves, repeated sparse trees, offline Welcome and expiry, lost last device, direct return, expansion across sibling devices, a refused invitation, administrator loss, simultaneous removals, partition repair, stale retries, attachment expiry and interrupted storage. Demonstrate that a revoked leaf cannot recover new traffic and a newly admitted one cannot obtain earlier keys. Measure bandwidth, catch-up and evidence limits. [Fixtures and provider checks](conformance/README.md) cover application bindings, real private handshakes, the expired-leaf case and a full 256-device admission. Require the [adapter contract](reconnect.md#what-the-mls-adapter-must-supply) on both sides of a change. One tested MLS stack cannot establish independent interoperability, partition convergence or erasure. Exercise all six typed changes with a queued Add, the approved expansion reference and a declined expansion. Interrupt each durable join write on the actual platform. Test the spent, uncertain and completed cases after restart, including a policy change between staging and installation. Reproduce a second interrupted replacement, partial joint success, shared observation boundaries, a late same-point removal at release, and aggregate key deletion with both ratchets under load.
