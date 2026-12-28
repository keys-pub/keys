# MLS conversations for two or more people

**Draft chat profile 01.** A conversation is one [Messaging Layer Security (MLS) group](https://www.rfc-editor.org/rfc/rfc9420.html) for 2–256 distinct identities, one active device each. A direct chat is a two-person group with stricter privacy rules. A creator starts alone and must install the initial membership change before sending content.

[RFC 9750 §2.2](https://www.rfc-editor.org/rfc/rfc9750.html#section-2.2) allows clients to perform authentication and delivery themselves. Keys uses owner-signed [contact bundles](history.md#4-contact-exchange), local decisions and peer exchange. Each sender encrypts once and gives each intended recipient a copy of the same MLS bytes. A saved file can carry those bytes between disconnected devices. The protocol specifies no account system, discovery endpoint, hosted mailbox or required relay.

| State | Permitted membership changes |
| --- | --- |
| Direct, forming | Add the one named peer from the founding policy. No chat data yet. |
| Direct, active | Both members can refresh keys. [Expansion](#expanding-a-direct-chat) requires consent from both people. Either can end the direct conversation. No removal or replacement in place. |
| Group | Any [current administrator](#concurrent-group-changes) may add and remove members. A group reduced to two stays a group. With only one member left, add members or close. |

Users can also choose **Start a separate group**. Create a fresh ID, policy, tree, packages and invitations. Keep the old conversation independent and private. Never merge timelines, keys or rosters by matching contact names. A new private message to a former direct peer must never route into a group.

## Cryptographic profile

Before any operation enforce [local profile policy](transitions.md#local-policy). A cryptographic profile change requires a [new conversation](transitions.md#conversations-and-pending-files). The in-place expansion below applies only within a single trusted profile.

Use MLS 1.0 per [RFC 9420](https://www.rfc-editor.org/rfc/rfc9420.html) with the [RFC 9750 architecture](https://www.rfc-editor.org/rfc/rfc9750.html). Require exactly [draft-ietf-mls-pq-ciphersuites-09 §2.9](https://datatracker.ietf.org/doc/html/draft-ietf-mls-pq-ciphersuites-09#section-2.9), proposed suite `0x0020`. It uses the [shared HPKE suite](messages.md#suite), SHA-384 for MLS hashes and ML-DSA-44 for MLS signatures. Preserve all [MLS HPKE labels and contexts](https://www.rfc-editor.org/rfc/rfc9420.html#section-5.1.3), the MLS key schedule and the draft's signature encoding. Archive slot framing and labels never apply inside MLS.

This restriction governs Keys traffic. [RFC 9420 §17.1](https://www.rfc-editor.org/rfc/rfc9420.html#section-17.1) still requires a conforming MLS client to implement classical suite `0x0001`. Never select it for a Keys group or retry with another suite. If the pinned profile is unavailable, disable group creation and joining. Review assignment and any changes before release.

Keys uses the same pure ML-DSA-44 signature algorithm and SHA-384 hash as this suite. Identity IDs, signing key IDs, group IDs, MLS hashes and MLS references use all 48 bytes. Random application message IDs remain 32 bytes. Preserve the [MLS signature input](https://datatracker.ietf.org/doc/html/draft-ietf-mls-pq-ciphersuites-09#section-4) and empty FIPS context. Authorize each fresh leaf signing key with a separate content key. Never use an owner or content key as an MLS leaf key.

### Device credentials

Use [MLS basic credentials](https://www.rfc-editor.org/rfc/rfc9420.html#section-5.3) with exactly the following 2,613 bytes as the opaque identity. K, I, D and H follow the [Keys encoding](history.md#1-identity-and-authority). The working epoch is a Keys history hash. The MLS epoch is a separate group counter.

```
P = K[48] || 01 || I[48] || workingEpoch[48] || H(leafSignaturePublicKey)[48]
credential = P || ML-DSA-44.Sign(contentSecret, D("mls-leaf") || P)
```

Resolve the candidate signer from a verified bundle, using the full key ID and exact key bytes. Check the length, K, version and signature before reading the rest of P. Require the expected I, its latest locally accepted working epoch and the full hash of the raw 1,312-byte leaf signature key. Reject reuse of any owner or content key as a leaf. Validate the MLS credential, leaf, capabilities, lifetime, suite and signatures. Reject duplicate identities and duplicate leaf keys. Generate separate leaf signing, leaf encryption and init secrets. Never reuse Archive keys.

For a direct chat require independent comparison of both identities. For a group, check the signed history for every leaf. A participant without a personally verified pin can be reviewed by full ID for this group alone. Bind this approval to the group ID and the full contact checkpoint. Retain the history for rollback and conflict checks. Mark the name as unverified and require approval of the roster before sending. Never let group review override a saved contact, clear a pending rotation or authorize a direct chat or Archive recipient. A changed checkpoint invalidates the approval. Missing or conflicting evidence blocks new sends. No peer can prove the absence of an unseen key change.

MLS framing and tree processing require a bounded protocol decoder. Use an established provider for all TreeKEM, transcript, proposal, path, signature, key schedule and confirmation checks. Isolate speculative decoding from committed state. Never interpret application bytes, act on proposed changes or display a sender until all relevant authentication and policy checks pass.

## Creation and permissions

Define a canonical policy manifest. Use unsigned big-endian fields, 32 random bytes per group, and 1–8 distinct 48-byte identity IDs as administrators in strictly increasing byte order. Include the creator. Use initialKind `00` for direct and `01` for group. Direct requires exactly the two intended participants as administrators, including the invitee before joining. No third identity may be named in that founding policy. Require exactly `35 + 48 * adminCount` policy bytes. The group ID is the full 48-byte hash. The random value makes a new group even with the same administrators.

```
policy = 01 || initialKind[1] || random[32] || u8(adminCount) || adminI[0] || ... || adminI[last]
group_id = H(D("mls-group") || policy)
```

Carry the current kind in a required [GroupContext extension](https://www.rfc-editor.org/rfc/rfc9420.html#section-13.4), private-use type `0xF101` in this draft. Its extension_data is exactly `01 || kind[1]`, with the same codes as initialKind. Advertise support in every leaf, include the extension type in MLS required_capabilities and fail on absence, duplicates or unsupported values. At group creation kind equals initialKind. The only permitted change is direct to group in the expansion commit. Never infer kind from member count or a transport label. Never change the founding policy or group ID during expansion.

Distribute the policy with each Welcome. Recompute and compare its group ID against the authenticated group context. An administrator has a role only while a member. A removed administrator regains the role on re-add, so warn and require explicit approval. Changing the administrator list requires a fresh group. Reject self-removal by a committer, duplicate targets, removal of the last administrator and removal followed by re-add in one Commit. Names and avatars are local labels.

## Concurrent group changes

Alice and Bob are group administrators. Alice can remove Carol while Bob's laptop is asleep. Bob can catch up from the saved Commit later. If he independently added Dan from the same state, those two Commits describe different successors. Applying both in arrival order would use the wrong parent for the second one.

**Permission.** Any founding administrator in the authenticated parent roster may issue a Commit. At creation only the creator is present. Never require a particular administrator to respond or authorize a substitute by timeout. With one administrator, that person must act. With none available, membership and key refresh wait or the users create a separate group. An ordinary member can send messages, propose their own Update and request departure. Direct chat [expansion](#expanding-a-direct-chat) still requires both people.

**Ordering.** [RFC 9420 §14](https://www.rfc-editor.org/rfc/rfc9420.html#section-14) requires a rule for competing Commits. A single scheduled writer would prevent honest races but make every change depend on that device. Use the first approach in [RFC 9750 §5.2.2](https://www.rfc-editor.org/rfc/rfc9750.html#section-5.2.2). Pause briefly and choose among the changes actually received. This gives peers with the **same valid candidates** the same result. A partition can still produce different results.

### What can compete

Require a fresh UpdatePath on every Commit. Outside initial formation and expansion, allow exactly one of the following shapes. The priority order is a Keys application choice.

| Priority | Change | Allowed content |
| --- | --- | --- |
| 1 | Remove | One or more inline Removes. |
| 2 | Add | One or more inline Adds with approved packages. Formation and the special expansion also rank here. |
| 3 | Refresh | A path alone or a path with members' own MLS Updates by reference. |

On refresh preserve the roster, identities and credential authorizations. Exclude mixed membership changes, external joins, PSKs, reinitialization, resumption and additional group extensions. Include the standard ratchet tree in GroupInfo for joining.

### Choosing one successor

1. **Prepare.** Catch up on known gaps. Identify the parent by group ID, epoch and confirmed transcript hash. If a candidate is pending, queue new intent for review in the next epoch. Otherwise prepare the Commit on a private copy. Persist its exact bytes, sender generation, pending state and any sealed Welcome before giving the Commit and its proposals to the parent members. Never issue a second Commit from that identity for that parent, even after a crash. Retry identical bytes only. The live epoch has not advanced.
2. **Collect.** Pause application sends and file releases. Start a two-second monotonic timer at local submission or the first authenticated candidate from a permitted sender. Skip the delay if the parent has only one administrator. This trial interval requires no shared clock and proves no agreement. Never reset it on retries. Process a complete file import batch together. Include all candidates received before the decision, even while waiting for missing evidence. Serialize input with installation.
3. **Check.** Verify the parent, sender, permitted change, proposal references, credentials, roster and path. Remaining members must verify MLS confirmation. Reject invalid input. If nothing valid or pending remains, resume in the same epoch. Fetch missing proposals from peers. Pause if evidence is missing or local policy prevents safe evaluation. Deduplicate identical authenticated content. Two distinct authenticated Commits by the same administrator for one parent require suspension. Keep at most one candidate per administrator.
4. **Choose.** Take the lowest priority number, then the lexicographically smallest author ID using all 48 bytes. This favors a fixed ID in repeated equal-priority races. Never rank by arrival or reachability. Never combine Commits. A recipient excluded by the leading change stops using the group and erases its secrets. It can check parent authentication and public changes but cannot confirm or install the next epoch.
5. **Install once.** Atomically recheck parent and policy, record the winner, install its successor and invalidate stale approvals and outbox work. Cancel distribution of losing changes. Immediately erase parent secrets and discarded candidate state. Only the author whose Add won locally may then release the matching [Welcome](https://www.rfc-editor.org/rfc/rfc9750.html#section-5.2.3). Keep the accepted handshake bytes for catch-up. A retry or restart cannot reopen the choice. Suspend on uncertain durable state.
6. **Review omitted changes.** Destroy losing Welcomes and abandon their package reservations permanently. Review outstanding intent against the new roster. Use fresh invitations for new Adds. Never replay a stale proposal or silently resend a draft. Keep sends blocked for any outstanding required removal. A losing author's fresh path did not take effect.

After sending or observing a valid pending proposal, hold application sends until a valid Commit advances the epoch, following [RFC 9420 §12.4](https://www.rfc-editor.org/rfc/rfc9420.html#section-12.4). Request regular key refresh during active use. Recovery after compromise requires fresh uncompromised material from the affected leaf or its removal. There is no bounded recovery time.

### Late changes and partitions

If Alice and Bob see both changes in time, Carol's removal wins and Bob discards Dan's Welcome. If each sees only their own change, both may accept different rosters and Bob may already have delivered a Welcome. Even an honest peer on Bob's side could still send Carol messages. A local decision cannot prove agreement, recall a released key or exclude someone from every partition.

Never rewind, keep old secrets to try a late Commit, or silently switch branches. A delayed ciphertext alone proves no conflict. On suspected divergence pause sends, retries and invitations. Compare the group ID, epoch and [epoch authenticator](https://www.rfc-editor.org/rfc/rfc9420.html#section-8.7) on independently trusted displays. Keep these checks outside the suspect group.

- **Different epochs.** Catch up the lagging peer from authenticated handshakes where possible. Compare again at the same epoch.
- **Matching authenticators for the same group and epoch.** These two peers agree on that epoch. Normal send checks still apply. This says nothing about an absent third peer.
- **Different authenticators for the same group and epoch, or unresolved doubt.** Freeze the old conversation. Cancel unsent work and pending Welcomes. An already released Welcome or message cannot be recalled. Start a fresh group with an explicitly reviewed roster, fresh ID, keys and packages. Never merge histories or unfreeze a known split because another peer matches. Peers that never compare may never learn of the split.

## Expanding a direct chat

Alice and Bob want to add Carol. Either person may propose. The other must commit the exact proposal. Here Alice proposes and Bob commits. Preserve the group ID and change membership and kind in one MLS Commit.

1. **Review.** Show both people the proposed three-person roster and the two founding administrators. Explain that reusing the group ID links the two stages. Get agreement before disclosing the roster to Carol. Alice uses the [group invitation](#content-and-limits) in her separate direct chat with Carol. Carol approves the policy, roster and expected committer and returns a fresh KeyPackage. She can then go offline.
2. **Propose.** Alice verifies Carol's keys and sends a standalone MLS Add proposal as a PrivateMessage in the direct epoch. Record its [ProposalRef](https://www.rfc-editor.org/rfc/rfc9420.html#section-5.2), proposer, exact KeyPackage, group, epoch and proposed roster. Hold application sends. No Welcome yet.
3. **Commit.** Bob verifies Alice's proposal and Carol's identity and confirms the new audience. His Commit contains only that Add by reference and one inline [GroupContextExtensions](https://www.rfc-editor.org/rfc/rfc9420.html#section-12.1.7) proposal replacing the kind with `01`. Include a fresh UpdatePath. Keep every other extension unchanged. Reject inline Add, same-author expansion, substitutions, missing references, different epochs, extra changes or a kind change alone.
4. **Install.** Verify that the new tree contains precisely Alice, Bob and Carol. Apply [the commit rules](#choosing-one-successor). Bob sends Carol the Welcome only if that expansion wins. Carol checks the signer, policy, group ID, roster, kind and own leaf. She cannot verify Alice's earlier private proposal herself. Both original clients enforce this consent rule. No participant can prevent another from privately copying plaintext.
5. **Protect earlier content.** Keep a permanent join boundary on the original devices. Give Carol no earlier keys, messages, reply excerpts, previews or attachment capabilities. Clear the direct shortcut. Reconfirm drafts for the new audience. A later removal never turns the group back into a direct chat.
6. **If declined.** Bob can close the epoch with a path-only Commit. Discard the pending invitation and package. The audience stays private. A cancellation cannot recall an already released Commit. If an update won before the proposal arrived, require a new review and package.

## Joining and removing members

1. **Direct handoff.** Bob generates a fresh [KeyPackage](https://www.rfc-editor.org/rfc/rfc9420.html#section-10) for one verified peer, Alice. Before sharing it, he records its reference, Alice's ID, the expected direct roster and the private state on one device. Give Alice the package in one [MLSMessage](https://www.rfc-editor.org/rfc/rfc9420.html#section-6) with wire format `mls_key_package`. Authenticate the handoff or independently compare the entire KeyPackageRef. The package signature alone does not bind it to the intended inviter. A previously exchanged, unused package lets Alice prepare a first message while Bob is offline. Otherwise wait for one. Never switch to Archive automatically.
2. **Reserve once.** Verify the package under the recipient's accepted bundle, desired suite and lifetime. Set a maximum lifetime of seven days for that invitation only. Check on handoff, Add and join. Expiry means exchanging a fresh invitation. It does not expire contacts, established sessions or permission to use a profile. Both sides durably reserve the reference for one invitation. The inviter must not use it for another group even on cancellation or retry. The receiver keeps its secrets out of backups and atomically consumes the reference on join. Erase the init secret on join, decline, abandonment or expiry. No fallback package. A copied public package cannot be physically recalled.
3. **Group consent.** For a group use the [invitation controls](#content-and-limits) over an existing direct chat with each invitee. The administrator handling the Add invites, except during expansion where the proposing founder invites. Each invitee records the policy, roster, intended committer and group ID with the returned package. Use the exact package approved for this action. In an established group, if the inviter disappears before issuing a Commit, another administrator may invite afresh. The invitee must close the old reservation and erase its init secret before accepting a replacement for that group. Never transfer a package or approval between administrators. If an earlier Commit may already have been sent, resolve it first. Reconfirm and reissue on changes.
4. **Welcome.** Add only the agreed peers. The initial direct Commit adds exactly the named second member without a kind change. A new named group starts with a single Commit adding the approved initial roster. Supply the founding policy, applicable contact bundles and matching MLS Welcome. For a group, require the recorded group ID, exact policy, group kind, resulting set of IDs and expected committer as signer. Verify the sender of the invitation separately when expanding. The joiner verifies the package reservation, inviter, authenticated GroupInfo signer, policy hash, kind, ratchet tree, confirmation, roster and own leaf. For direct formation require the verified peer to be the creator and signer, the two agreed IDs as both members and administrators, direct kind and epoch 1. Reject missing consent or duplicate joins. Install only after user acceptance. Never release messages or files before acceptance. Catch up from the joining epoch only.
5. **Remove or replace.** Freeze sends upon learning of a required removal or a stale credential. Any other current administrator may exclude the leaf by a Remove with a fresh path. Verify the remaining members without requiring cooperation from the departing user. Allow the necessary removal even if a removed identity is now blocked. If no trustworthy administrator can act, start a fresh group. Restart a direct chat after device or working-key replacement. For a group, remove the old leaf before rejoining with a new package in a later epoch. Never copy MLS state to a new device. A removed member may read earlier content and any old-epoch messages released by unaware peers.

## Ordering and offline delivery

Exchange one complete MLSMessage at a time through a user-selected transport. Use MLS 1.0 framing with `mls_private_message` for application data, proposals and Commits, `mls_welcome` for Welcome and `mls_key_package` for standalone packages. Reject other wire formats, object types, nested wrappers and trailing bytes. For offline handoff, export the exact binary MLSMessage as a file. Transfer policy bytes, contact bundles and encrypted attachment bytes as separate bounded objects. The recipient selects the object type. Treat any filename, transport label or claimed sender as untrusted. Transports can observe participants, timing and sizes, and may delay, duplicate, reorder or suppress data.

- **Send.** Check the latest locally accepted roster, credentials, working epochs, pending changes and profile policy. Bind confirmation to the exact group, kind, epoch, confirmed transcript hash and audience. Persist the sender generation advance and immutable encrypted outbox bytes atomically before release. Track per-recipient handoff by `H(D("mls-item") || MLSMessage)`. Send the same bytes to each intended peer. A local queue or file export proves no remote delivery. Without a later exchange or a copy carried to the recipient, delivery cannot occur.
- **Receive.** Stage bounds, group, epoch, generation, sender, MLS authentication and membership checks before applying changes. Route every Commit through [the same decision](#choosing-one-successor), including on file import. Ignore exact duplicates. Never retain sent message keys to decrypt echoes. Consume an authenticated application generation even if the inner payload is invalid. Persist replay protection, secret erasure and accepted state before display. No global ordering of application messages is promised.
- **Catch up.** Exchange missing handshake bytes with existing peers in epoch order, with proposals before their referring Commit. Process available earlier messages first, then erase superseded epoch secrets. Delayed old messages can be lost. Never rewind to decrypt one. Future-epoch items wait for their missing Commit. Hold at most 64 out-of-order items or 8 MiB per group, whichever comes first. Limit generation skips to 128 per sender and 1,024 per group. Delete skipped keys at the epoch boundary or within 24 hours. Bound the local encrypted retry queue to 256 MiB per group, excluding attachments. On exhaustion pause new submissions and surface missing items.
- **Recover.** If a missing Commit or proposal cannot be obtained, stop using that state. Compare the group ID, epoch and MLS epoch authenticator independently with peers. Rejoin a healthy group with fresh credentials after removal or create a new group on an unresolved fork. Never fill a gap from an unauthenticated snapshot. Retain no previous epoch secrets for recovery.

## Content and limits

Use MLS application data `01 || u8(type) || messageID[32] || body`. Generate a fresh random message ID per event. Deduplicate by group, sender and ID. Reject unknown versions, unknown types and extra bytes.

| Type | Body | Rule |
| --- | --- | --- |
| `01` Text | 1–65,535 bytes of UTF-8 | Display as plain text. |
| `02` Reply | 32-byte parent ID then text under the same limit | Show an unknown, ambiguous or pre-membership parent as unavailable. Never fetch previous epochs to fill a reply. |
| `03` Leave request | Empty | Group only. The sender requests their own removal. Any other current administrator can complete the change. |
| `04` File | Remaining 96 bytes of the [130-byte descriptor](messages.md#descriptor-and-object) | Send the common prefix only once. The encrypted object travels separately. |
| `05` Group invitation | `u16(policyLength)`, `policy`, `committerI[48]`, `u16(count)`, `sortedIDs` in that order | Established direct chat only. The proposed result is always a group, including expansion of a direct chat. |
| `06` Acceptance | `invitationMessageID[32]` followed by `KeyPackage` | Established direct chat only. Include the raw MLS KeyPackage structure through end of input, without an MLSMessage wrapper. |

For invitations, require the exact founding policy above and derive the group ID from it. Require 2–256 distinct 48-byte identity IDs in strictly increasing byte order, including both direct peers and the expected committer. The committer must be a founding administrator. Compare the Welcome signer to this exact ID. The invitee can check the agreed outcome but has no authenticated view of prior epochs. Existing members must check the author's permission in the parent and apply the [ordering rules](#choosing-one-successor). Match an acceptance to one outstanding invitation on that channel and verify the accepted identity, package and roster before proposing membership. A changed invitation requires renewed approval. These controls carry no file keys or history.

Use empty MLS authenticated data. No application data in Welcome or handshake extensions.

Cap sent and received application frames at 128 KiB, KeyPackages at 64 KiB and handshakes, tree imports and Welcome at 16 MiB each. Enforce the limits before decoding. Reject larger inputs. If a proposed Commit cannot fit, obtain approval for a smaller change before proceeding. Keep secret state device-bound, encrypted and excluded from backups. Lock cancels pending work and wipes unwrapped secrets. Never clone a tree or resume from a rolled-back store. Destroy superseded state and preserve closed group ID tombstones. No automatic transcript backup, read receipts, group history export or per-recipient file-key fan-out. Never switch a group send to Archive or broadcast a set of direct messages on failure.

## Release gate

Require two interoperating implementations of this exact draft suite, plus load tests at 2, 32 and 256 members. Measure change latency and split frequency with realistic delays and offline imports before finalizing the draft timer. Exercise two-member setup, approved expansion, missing or substituted proposals, refusal, a private draft crossing the boundary, reduction to two, concurrent changes in either order, incomplete candidate sets, one or all administrators offline, offline joins, offline removal, stale sends, leave requests, hidden forks, recovery and multi-epoch catch-up. Confirm a joiner cannot read a pre-join message and a removed device cannot open a post-removal message. Include offline first-contact attachments, expiration and chat expansion during a peer transfer. The [fixture checks](conformance/README.md) cover application policy, credentials and attachment bytes outside MLS. MLS interoperability, queue durability and erasure remain unverified.
