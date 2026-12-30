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

Record locally encrypted membership evidence from a verified point. Retain that base public tree, GroupContext, interim transcript hash, administrator policy, authorized endpoint bindings, and the exact [AuthenticatedContent](https://www.rfc-editor.org/rfc/rfc9420.html#section-6) for each installed Commit and referenced proposal. Retain required owner history proofs with the contact store. Membership records contain linkable identities and group activity. Restrict access as for a private roster. Keep neither old traffic, skipped keys, leaf secrets, Welcome secrets, attachment keys nor application messages in this log. Bound evidence to 1,024 transitions and 256 MiB per group. Advance the base only to a locally verified point. Larger gaps can prevent automatic repair.

1. Start from the latest **locally established** point shared with the offered history. Do not trust a peer-supplied tree or roster as an anchor. Check each original parent, sender endpoint, MLS signature in its original private-message context, authenticated change code, proposal references, invitation or repair binding, grant and membership permissions. Verify referenced withdrawals independently. Include all sibling grants when checking a person-level action.
2. Recompute the public tree, available path checks, context, [transcript](https://www.rfc-editor.org/rfc/rfc9420.html#section-8.2), kind and endpoint roster through the claimed tip. Check public evidence against installed records. Reject missing steps, ambiguous parentage or unsupported data. Check each step against the historical evidence, without treating it as proof of time. A superseded actor cannot sponsor a new action. If a revoked or disputed actor's action is material to resolving a conflict and its authority is uncertain, require review.
3. Public evidence authenticates signed actions. It cannot verify a remote confirmation MAC without secrets, prove path decryption, prove that someone installed a candidate, or certify completeness. A conflicting confirmation tag for one signed action is grounds for review. Do not treat public data alone as an installed state. Only a normal MLS transition with local validation or a checked fresh Welcome can install one. Never release content based only on a public transcript.

### What the MLS adapter must supply

Use a supported, handshake-only interface for **sent and received** changes. Preserve the exact TLS encoding, including the original order, wire format `mls_private_message`, authenticated data, sender and all length prefixes. A list of resulting members or high-level proposal objects loses information. Never convert a private handshake to a PublicMessage or ask a signer to sign a second representation.

- Capture a Commit and its one referenced expansion proposal, if present. Retain only authenticated handshake data. A provider may expose the canonical record directly. Alternatively collect the exact [SignContent](https://www.rfc-editor.org/rfc/rfc9420.html#section-5.1.2) and signature for that operation, validate the label `MLS 1.0 FramedContentTBS`, version, wire format, member sender and bound parent GroupContext, and pair them with the same transition's confirmation tag for a Commit. Require byte-exact round trip. Never capture application signatures or plaintext, enable general signing logs or retain ratchet secrets.
- Stage evidence privately. Mark a local step installed only in the transaction that commits successful provider authentication, C2 validation and the resulting state. An exact record supplied later over an approved independent handoff can fill a gap **only** after matching the locally authenticated parent, resulting tree, context, confirmed hash and tag and all referenced proposals. Keep detached peer records separate from locally installed facts.
- If the adapter cannot provide or check the required records, disable automatic split repair for that interval. Show the gap, allow ordinary in-order MLS catch-up where independently safe and hold disputed releases. Never infer a missing signed action from the roster or reconstruct a new signature. An implementation claiming full support must demonstrate both directions and independent validation.

For a member Commit, the following are RFC encodings. `V(x)` includes the canonical MLS variable-length prefix. `frame` is the complete FramedContent. `parentInterim` comes from the checked parent. Use the [RFC starting values](https://www.rfc-editor.org/rfc/rfc9420.html#section-8.2) at epoch zero.

```
tbs       = u16(1) || u16(2) || frame || parentGroupContext
signed    = V("MLS 1.0 FramedContentTBS") || V(tbs)
action    = u16(2) || frame || V(signature)
recordMLS = action || V(confirmation_tag)
confirmed = SHA384(parentInterim || action)
interim   = SHA384(confirmed || V(confirmation_tag))
```

Verify the original ML-DSA-44 signature over `signed` using the correct parent leaf. A referenced proposal has its own frame, sender and signature at that parent and no confirmation tag. Recompute its [ProposalRef](https://www.rfc-editor.org/rfc/rfc9420.html#section-5.2) over its complete AuthenticatedContent, then check the Commit reference and both owners' permissions. Compare the calculated values with records for every known step. The confirmation tag is **outside** the signature and the confirmed hash. A peer tag can link steps in a public transcript. Only normal MLS processing can authenticate confirmation with the epoch secret.

## Decide and reconcile

For multiple verified paths, start at the first divergence and choose one child at a time by [priority and full endpoint](groups.md#choosing-one-successor). A strict prefix is behind. Choose the entire winning lineage through its available tip. A previously discarded path cannot be installed by replay. Two distinct signed actions by the same endpoint at one parent require review. Different devices of the same owner are different authors. Never substitute a reachable losing history for an unavailable winner.

1. **Carry safety decisions forward.** Merge verified owner extensions by prefix, never by voting. Conflicting owner histories freeze the owner independently of group ordering. Persist the union of withdrawals and retirements, and all authorized whole-person Evicts on the divergent paths. Include losing local siblings as well. Index a person obligation by owner and the signed removal evidence, a device obligation by exact `(I,G)`. Derive the latter even when a device withdrawal has not yet caused any Commit. A repair's internal Remove has neither meaning.
2. **Remove first.** On the winning history satisfy every whole-person obligation by removing every leaf of that person through an eligible administrator. A person obligation covers sibling and newly admitted devices. Perform Prunes of every remaining revoked endpoint by any eligible survivor. Never remove a healthy sibling just because it shares I with a withdrawn device. Recompute outstanding actions after each installed result. Record satisfaction and the reconciled checkpoint so a duplicate cannot undo a later deliberate readmission. An explicit readmission concurrent with an unresolved expulsion, removal of every viable sponsor or administrator, or unclear authority needs review. No sends while obligations remain.
3. **Keep admissions scoped.** Keep only admissions on the continuing history, subject to current authority, review and removal obligations. Never import a losing admission or transfer an unconsumed package or consent. A lost direct-to-group expansion must not expose the private chat. A winning expansion must exhibit the exact two-owner approval and binding. Do not interpret a losing Welcome as approval of a later join.
4. **Restore only continuing endpoints.** Keep devices with live state on the winning path in place. A stranded participant may rejoin automatically only for the same uninterrupted endpoint, under the conditions below. Another active device of the same owner is neither the stranded device nor a source of ratchet state.
5. **Keep durable boundaries.** Record accepted lineage, discarded branch IDs, decisions, completed exchange IDs and outstanding obligations against rollback. Repeat on new evidence. Keep already displayed history attributed to the original branch. A losing refresh needs a new operation. Never transfer old message keys or send pending plaintext across the split.

Suppose two administrators independently remove Carol and Dan from the same parent. Carol has two devices. The canonical history may initially have just one expulsion. Before releasing new content, the continuing administrator removes any of Carol's two leaves and Dan's leaf still present. An offline administrator is unnecessary if another authorized one survives. No rule can recall messages delivered during the split.

### When a removal is complete

Keep one durable decision per `(groupID, parent point, author E, target I, action)` for a verified Evict, one per target for a batch. Here `action` includes the original signature as above. Preserve authenticated parent identity and full evidence for unresolved cases. Equality uses these exact inputs. A different confirmation tag is a conflict, never a new or completed removal. A grant closure comes from the owner history and remains permanent, independent of the group log.

- Begin **pending** even on the discarded path. Before resuming releases, prove that no leaf for that owner remains on the locally accepted lineage. Record **settled** with that exact installed exclusion point (or a checked, accepted point already proving absence) and its lineage. A peer report of completion has no authority.
- Permit [an explicit return](groups.md#return-after-removal) only at a later admission on that same lineage after all applicable obligations were settled. Persist the new admission point and endpoint with the reviewed decision. Duplicate evidence for a settled action leaves that later admission intact. A distinct competing expulsion or a return whose order cannot be established keeps the conversation on hold.
- Check continuity at **every** intermediate step on every relevant path, even if an endpoint disappears and returns with identical bytes. A replacement preserving membership is distinct from a new admission. On a change of preferred path re-establish each settlement on the chosen history. Never carry a completion point sideways between forks. Compact old evidence only while preserving decision identity, accepted ancestry, closed operations and later approvals against replay. If the bound prevents this, require review.

## Replace a stranded leaf

Use one [MLS Remove and Add](https://www.rfc-editor.org/rfc/rfc9420.html#section-12.2) in a Commit marked Repair. This is the only same-Commit replacement. It restores an existing endpoint's position with fresh keys. It cannot authorize another device, restore a lost secret or readmit a removed person.

**After a split.** Both requester and sponsor must be distinct endpoints, continuously admitted from the common checkpoint through both tips with unchanged grants, no unresolved status or pending removal. Require a verified independent route to those exact devices. Any eligible continuing endpoint on the chosen history can sponsor this narrow action. Compare policy, kind, roster, target endpoint and keys. Automatic repair requires an unchanged or reduced previously approved audience, a continuously held local device signer, authorized local key use and no trust expansion. Otherwise require explicit review, or an ordinary invitation if continuity has ended.

**After a failed Welcome.** An admitted device may never have installed the first Welcome. It has no locally established head for this membership. This case always needs explicit approval from both sides. Require the original private reservation and matching installed Add, the same healthy signer and grant, and a distinct live sponsor who verified that admission and can establish uninterrupted membership of both devices through the current point. Resolve any split first. If a previous replacement was submitted, reconcile its exact result and link it to this admission before proceeding. Never use this exception to restore lost state, bypass a refusal, remove a dispute or reopen a closed membership.

Compare the original package reference, admission, exact current parent context and public tree, policy, kind, roster, roles and both endpoints over a personally verified private handoff. The sponsor proves continuity from its installed record. The requester independently checks the original agreement and explicitly approves this view as the basis for a **fresh join**. This relies on the verified sponsor for the prior history, as in an invitation. Do not label it a local installation. Close the old reservation and erase unused secrets before generating a replacement. If the user cannot establish which instance holds current state or confirm this exact view, hold for review or arrange authorized removal.

**One replacement procedure for both cases**

1. [Check the proposed tree](groups.md#check-the-whole-tree-before-inviting) and [reserve one operation](groups.md#one-reservation-per-operation) bound to both observed heads (or original admission and verified target for a failed Welcome), requester, sponsor, policy, kind, target roster, policy revisions and random exchange ID. These are local records. The signed extension below binds the exact parent, group, exchange and endpoints.
2. The requester generates a single-use KeyPackage with fresh signature, leaf encryption and init keys and a fresh credential by the **same** grant. Require exactly one signed `0xF103` KeyPackage extension, no `0xF102`. Use the 329 bytes below. The target is the current winning parent after required removals.

```
repair = 02 || groupID[48] || targetPoint[56] || sponsorE[96] ||
         requesterE[96] || exchangeID[32]
```

3. Follow ordinary [package limits and erasure](groups.md#invitations-and-joining). Check availability of the target and the requester's fresh consent bound to it. The sponsor commits **exactly one inline Remove** of the old requester leaf and **one inline Add** of this package. Either list order is valid. Preserve the original authenticated order. [RFC 9420 §12.3](https://www.rfc-editor.org/rfc/rfc9420.html#section-12.3) applies removals before additions. No reference or additional proposal. Require a fresh path, unchanged policy, kind, roles and exact set of endpoints. The new index need not equal the old one. Every incumbent checks change code, target point, committer E, exact old and new requester E, credential, package and resulting audience. No self-removal, grant substitution or new authority. Only after local installation and the [release check](transitions.md#one-release-check) send transition evidence and the matching one-recipient Welcome privately to the requester.
4. The requester verifies the exact reserved transition and rechecks the agreed points, fresh consent and all authorizations. If a discarded live participation exists, irreversibly end it **before** installing a new group state with the same group ID. Persist a recoverable pending operation and new package secrets separately from the discarded ratchet. Never run two live states or resurrect the old one after a crash. Verify the fresh Welcome against package, group, profile, policy, tree, successor point, confirmation, signer endpoint, expected audience and own fresh leaf. Follow [group ID uniqueness](https://www.rfc-editor.org/rfc/rfc9420.html#section-12.4.3.1). A failed validation leaves participation on hold.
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

Choose a fresh exchange ID for each Probe sequence. Bind it to both endpoints, independent route, group, starting point and advertised tip. For a split, Probe both ways and verify both paths before replacement. For a failed Welcome, use the explicit private handoff above to agree on the original admission and target before exchanging Replace and Result. Never invent a requester head. Use the stranded requester's exchange ID for Replace and Result. On a new target compare again. Reject superseded or unsolicited replies. Persist consumed IDs and exact pending responses for idempotent retry.

Use 65,536-byte parts, only the last possibly shorter. Empty Probe has one empty part at zero. Require consistent totals, aligned offsets, checked additions, complete coverage and no overlaps. Ignore identical retries, reject conflicting duplicates. Bound individual and aggregate staging to 256 MiB per group. Apply backpressure and surface gaps. Keep controls private and out of backups and chat history.

## Limits and release tests

Convergence needs eventual exchange of the relevant evidence, a usable preferred history, a qualified sponsor, stable enough conditions to complete repairs and an independent channel. Unending change, missing evidence, a hidden fork, ambiguous authority, malicious members or no surviving live state can defeat progress. Pause and show the reason. An independently established fresh group is an explicit last resort.

[RFC 9750 §§5.2–5.3](https://www.rfc-editor.org/rfc/rfc9750.html#section-5.2) discusses delivery and repair tradeoffs. [Decentralized MLS draft 03](https://datatracker.ietf.org/doc/html/draft-kohbrok-mls-dmls-03) proposes different key-schedule behavior. This draft keeps standard MLS and pays for signed public evidence, extra private exchanges and fresh memberships. Independent review of detached transcript validation and live provider support is required.

Rehearse equal and unequal forks, sibling authors, two different removals, a device withdrawal on a losing path, last-device loss, stale invitations, missing grants, a sponsor under removal, replayed and interrupted handoffs, a third branch, concurrent repairs, confirmation discrepancies and control limits. Test the adapter's sent and received private Commit and expansion records, exact signatures, conflicting tags, missing data, settlement replay, a deliberate return, both Repair proposal orders and expiry after installation. Show which endpoints could read content at every point. The [provider experiment](conformance/README.md) checks two signed removals against live local installations. It does not independently validate arbitrary discarded public trees or prove convergence, remote confirmation, secure erasure or crash safety.
