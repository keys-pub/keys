# Reconnecting a conversation

**C2 design proposal.** Continue an existing MLS group after a network partition using verified evidence and fresh memberships. Never combine ratchets, require an election, wait for a quiet interval, or send an old epoch secret to a peer. This is an application recovery procedure. [MLS](https://www.rfc-editor.org/rfc/rfc9420.html#section-14) by itself does not reconcile divergent installed epochs.

Suppose Alice's Mac and phone are on different sides of a split. Her Mac commits a Refresh. Her phone acts for Alice, a group administrator, and commits Dan's removal. Both are legitimate signers for Alice. Their grants differ, so this is a race between endpoints. The removal wins under [the ordering rule](groups.md#choosing-one-successor). If Alice instead withdraws the Mac while disconnected, no winning branch may silently keep using its leaf. Her owner's verified withdrawal must be applied even when it arrived from the discarded branch.

## Detect and compare

Exchange ordinary missing MLS handshakes on reconnect. Compare the group ID and [points](groups.md#creation-and-permissions) on independent channels when available, on explicit sync and after unexplained gaps. Begin at an installed point from epoch 1 onward. An epoch number is insufficient. A delayed ciphertext or decryption failure alone cannot demonstrate a split.

| Observation | Required action |
| --- | --- |
| Same verified head | Check the current roster, owner evidence, local policy and pending changes. No repair if all agree. |
| One verified prefix | Supply missing authenticated handshakes in order. No fresh package. |
| Different children of an established common point | Hold application sends, retries, ordinary admissions and file releases. Compare the paths below. |
| Unrelated group, untrusted report, invalid or stale data | Discard. Never permit unsolicited rollback or change membership. |
| Missing evidence or inconsistent authentication | Wait for proof or review. Neither height nor the first reachable peer resolves it. |

Compare [epoch authenticators](https://www.rfc-editor.org/rfc/rfc9420.html#section-8.7) on trusted displays if in doubt. Equal heads with different authenticators require investigation. An authenticated incompatible report suspends new releases until resolved. Compare the **full parent context**, including interim transcript hash and tree, before treating two public paths as siblings.

## Evidence without old secrets

Record locally encrypted membership evidence from a verified point. Retain that base public tree, GroupContext, interim transcript hash, administrator policy, authorized endpoint bindings, and the exact [AuthenticatedContent](https://www.rfc-editor.org/rfc/rfc9420.html#section-6) for each installed Commit and referenced proposal. Retain required owner history proofs with the contact store. Keep neither old traffic, skipped keys, leaf secrets, Welcome secrets, attachment keys nor application messages in this log. Bound evidence to 1,024 transitions and 256 MiB per group. Advance the base only to a locally verified point. Larger gaps can prevent automatic repair.

1. Start from the latest **locally established** point shared with the offered history. Do not trust a peer-supplied tree or roster as an anchor. Check each original parent, sender endpoint, MLS signature in its original private-message context, authenticated change code, proposal references, invitation or repair binding, grant and membership permissions. Verify referenced withdrawals independently. Include all sibling grants when checking a person-level action.
2. Recompute the public tree, available path checks, context, [transcript](https://www.rfc-editor.org/rfc/rfc9420.html#section-8.2), kind and endpoint roster through the claimed tip. Check public evidence against installed records. Reject missing steps, ambiguous parentage or unsupported data. Check each step against the historical evidence, without treating it as proof of time. A superseded actor cannot sponsor a new action. If a revoked or disputed actor's action is material to resolving a conflict and its authority is uncertain, require review.
3. Public evidence authenticates signed actions. It cannot verify a remote confirmation MAC without secrets, prove path decryption, prove that someone installed a candidate, or certify completeness. A conflicting confirmation tag for one signed action is grounds for review. Do not treat public data alone as an installed state. Only a normal MLS transition with local validation or a checked fresh Welcome can install one. Never release content based only on a public transcript.

## Decide and reconcile

For multiple verified paths, start at the first divergence and choose one child at a time by [priority and full endpoint](groups.md#choosing-one-successor). A strict prefix is behind. Choose the entire winning lineage through its available tip. A previously discarded path cannot be installed by replay. Two distinct signed actions by the same endpoint at one parent require review. Different devices of the same owner are different authors. Never substitute a reachable losing history for an unavailable winner.

1. **Carry safety decisions forward.** Merge verified owner extensions by prefix, never by voting. Conflicting owner histories freeze the owner independently of group ordering. Persist the union of withdrawals and retirements, and all authorized whole-person Evicts on the divergent paths. Include losing local siblings as well. Index a person obligation by owner and the signed removal evidence, a device obligation by exact `(I,G)`. Derive the latter even when a device withdrawal has not yet caused any Commit. A repair's internal Remove has neither meaning.
2. **Remove first.** On the winning history satisfy every whole-person obligation by removing every leaf of that person through an eligible administrator. A person obligation covers sibling and newly admitted devices. Perform Prunes of every remaining revoked endpoint by any eligible survivor. Never remove a healthy sibling just because it shares I with a withdrawn device. Recompute outstanding actions after each installed result. Record satisfaction and the reconciled checkpoint so a duplicate cannot undo a later deliberate readmission. An explicit readmission concurrent with an unresolved expulsion, removal of every viable sponsor or administrator, or unclear authority needs review. No sends while obligations remain.
3. **Keep admissions scoped.** Keep only admissions on the continuing history, subject to current authority, review and removal obligations. Never import a losing admission or transfer an unconsumed package or consent. A lost direct-to-group expansion must not expose the private chat. A winning expansion must exhibit the exact two-owner approval and binding. Do not interpret a losing Welcome as approval of a later join.
4. **Restore only continuing endpoints.** Keep devices with live state on the winning path in place. A stranded participant may rejoin automatically only for the same uninterrupted endpoint, under the conditions below. Another active device of the same owner is neither the stranded device nor a source of ratchet state.
5. **Keep durable boundaries.** Record accepted lineage, discarded branch IDs, decisions, completed exchange IDs and outstanding obligations against rollback. Repeat on new evidence. Keep already displayed history attributed to the original branch. A losing refresh needs a new operation. Never transfer old message keys or send pending plaintext across the split.

Suppose two administrators independently remove Carol and Dan from the same parent. Carol has two devices. The canonical history may initially have just one expulsion. Before releasing new content, the continuing administrator removes any of Carol's two leaves and Dan's leaf still present. An offline administrator is unnecessary if another authorized one survives. No rule can recall messages delivered during the split.

## Replace a stranded leaf

Use one [MLS Remove and Add](https://www.rfc-editor.org/rfc/rfc9420.html#section-12.2) in a Commit marked Repair. This is the only same-Commit replacement. It restores an existing endpoint's position with fresh keys. It cannot authorize another device, restore a lost secret or readmit a removed person.

1. Both requester and sponsor must be distinct endpoints, continuously admitted from the common checkpoint through both tips with unchanged grants, no unresolved status or pending removal. Require a verified independent route to those exact devices. Any eligible continuing endpoint on the chosen history can sponsor this narrow action. No administrative discretion is involved. Compare policy, kind, roster, target endpoint and keys. Automatic repair requires an unchanged or reduced previously approved audience, a continuously held local device signer, authorized local key use and no trust expansion. Otherwise require explicit review, or an ordinary invitation if continuity has ended.
2. Reserve one operation bound to both observed heads, requester, sponsor, policy, target roster, policy revisions and random exchange ID. The requester generates a single-use KeyPackage with fresh signature, leaf encryption and init keys and a fresh credential by the **same** grant. Require exactly one signed `0xF103` KeyPackage extension, no `0xF102`. Use the 329 bytes below. The target is the current winning parent after required removals.

```
repair = 02 || groupID[48] || targetPoint[56] || sponsorE[96] ||
         requesterE[96] || exchangeID[32]
```

3. Follow ordinary [package limits and erasure](groups.md#invitations-and-joining). Check availability of the target and the requester's fresh consent bound to it. The sponsor commits an inline Remove of the old requester leaf and an inline Add with this package. Require a fresh path, unchanged policy, kind, roles and exact set of endpoints. The new index need not equal the old one. Every incumbent checks change code, target point, committer E, exact old and new requester E, credential, package and resulting audience. No self-removal, grant substitution or new authority. Only after local installation send transition evidence and matching Welcome privately to the requester.
4. The requester verifies the exact reserved transition and rechecks both tips and all authorizations. Irreversibly end the discarded live participation **before** installing a new group state with the same group ID. Persist a recoverable pending operation and new package secrets separately from the discarded ratchet. Never run two live states or resurrect the old one after a crash. Verify the fresh Welcome against package, group, profile, policy, tree, successor point, confirmation, signer endpoint, expected audience and own fresh leaf. Follow [group ID uniqueness](https://www.rfc-editor.org/rfc/rfc9420.html#section-12.4.3.1). A failed validation leaves participation on hold.
5. Atomically consume the reservation, install fresh state and mark the history boundary. A new membership can start at a lower numeric epoch than the discarded path. Never lower storage revisions, reset replay protection for the original lineage or reuse a sender generation. On a changed target before submission obtain a fresh comparison and package. After possible submission resolve that exact result first. Retry immutable pending output only. Use ordinary catch-up after successful rejoin.

No retention of old epoch secrets is required. If the only other party is offline or the original device is lost, no background peer can manufacture the missing authority.

## Peer exchange

Use [control type 07](groups.md#content-and-limits) in a separate healthy personally verified direct conversation or carry the same complete control payloads through an independently authenticated, confidential peer handoff. Require exact sender and intended endpoint, both current members in the sender's view. For paired devices of the same owner, use a verified pairing. Share evidence only for periods of joint membership, with approval for all devices able to read the carrying channel. Never use the split conversation to authenticate its own recovery. If a suitable independent channel does not exist, wait. There is no default service.

The application prefix includes a fresh message ID per part. Use [I2 conventions](history.md#binary-conventions). Include the destination endpoint to disambiguate sibling recipients. Authenticate the source from the carrying channel. Ignore messages for a different local E.

```
body   = groupID[48] || destinationE[96] || exchangeID[32] || op[1] ||
         u32(total) || u32(offset) || part
record = u16(proposalCount) || proposal[0] || ... || proposal[last] || commit
```

Each proposal and commit in a record is a u32 byte length and the original MLS AuthenticatedContent. Include only referenced proposals in reference order (at most one, for expansion). Inline proposals stay inside the Commit. Require exact lengths and EOF. The Result ends with one entire MLSMessage carrying the Welcome.

| Op | Logical payload | Direction |
| --- | --- | --- |
| `01` Probe | Empty | Requester to peer |
| `02` Heads | `u16(count)` then 1–1,025 consecutive points, oldest first | Peer to requester |
| `03` Fetch | Common point then advertised tip | Requester to peer |
| `04` Path | `u16(count)` then 1–1,024 records through that tip | Peer to requester |
| `05` Replace | One raw bound KeyPackage | Stranded requester to continuing sponsor |
| `06` Result | One record then Welcome as above | Sponsor to requester |

Choose a fresh exchange ID for each Probe sequence. Bind it to both endpoints, independent route, group, starting point and advertised tip. Probe both ways and verify both paths before replacement. Use the stranded requester's exchange ID for Replace and Result. On a new target compare again. Reject superseded or unsolicited replies. Persist consumed IDs and exact pending responses for idempotent retry.

Use 65,536-byte parts, only the last possibly shorter. Empty Probe has one empty part at zero. Require consistent totals, aligned offsets, checked additions, complete coverage and no overlaps. Ignore identical retries, reject conflicting duplicates. Bound individual and aggregate staging to 256 MiB per group. Apply backpressure and surface gaps. Keep controls private and out of backups and chat history.

## Limits and release tests

Convergence needs eventual exchange of the relevant evidence, a usable preferred history, a qualified sponsor, stable enough conditions to complete repairs and an independent channel. Unending change, missing evidence, a hidden fork, ambiguous authority, malicious members or no surviving live state can defeat progress. Pause and show the reason. An independently established fresh group is an explicit last resort.

[RFC 9750 §§5.2–5.3](https://www.rfc-editor.org/rfc/rfc9750.html#section-5.2) discusses delivery and repair tradeoffs. [Decentralized MLS draft 03](https://datatracker.ietf.org/doc/html/draft-kohbrok-mls-dmls-03) proposes different key-schedule behavior. This draft keeps standard MLS and pays for signed public evidence, extra private exchanges and fresh memberships. Independent review of detached transcript validation and live provider support is required.

Rehearse equal and unequal forks, sibling authors, two different removals, a device withdrawal on a losing path, last-device loss, stale invitations, missing grants, a sponsor under removal, replayed and interrupted handoffs, a third branch, concurrent repairs, confirmation discrepancies and control limits. Show which endpoints could read content at every point. [Policy checks](conformance/README.md) cannot prove convergence, remote confirmation, secure erasure or crash safety.
