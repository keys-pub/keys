# Reconnecting an MLS conversation

**Design goal.** Keep the same conversation, group ID, policy and local history across an ordinary network partition. Keep one live MLS state per device. Continue one history and restore other eligible devices with fresh keys. Never combine secrets, rewind a ratchet or require an election, vote, timer or external service. This is a proposed Keys application policy for [MLS](groups.md), with no change to the MLS key schedule.

Alice removes Carol while Bob removes Dan on a disconnected Mac. Both changes start at the same epoch. When the Macs reconnect they agree which history to continue. Suppose Alice's wins. Alice first removes Dan on that history, then replaces Bob's stranded leaf with one authorized by Bob. Bob rejoins the same group. Carol and Dan stay out. Neither side can recall messages already delivered during the partition.

## Detect and compare

On ordinary reconnect, exchange queued MLS handshakes and process missing epochs normally. A healthy chat needs no second channel or acknowledgment. Where a separate [verified direct chat](#peer-exchange) exists, compare checkpoints automatically on reconnect, on explicit sync and after unexplained gaps. Hold affected sends if incompatible histories are reported by an authenticated peer. If the group channel itself has diverged, obtain independent evidence before attempting repair. A checkpoint is the group ID, epoch and full MLS confirmed transcript hash. Equal epoch numbers alone prove nothing. Use only installed checkpoints from epoch 1 onward.

| Observation | Action |
| --- | --- |
| Same head | Continue after normal policy and roster checks. This comparison only covers these peers. |
| One head occurs in the other's history | Replay missing authenticated MLS messages in order. Check the resulting head. No new package is needed. |
| Different children of a common checkpoint | Hold sends, retries, new invitations and file releases. Validate the two paths and reconcile below. |
| Unrelated group, unsolicited reply, invalid data or stale packet | Discard it. It cannot authorize a membership change or reset a group. |
| Missing common checkpoint, incomplete evidence or inconsistent authentication | Keep affected work pending. Request missing data or independent review. Never guess from a larger epoch or an unverified snapshot. |

Check for a common prefix even at different heights. If a peer advertises an incompatible head where an authenticated local decision is already installed, run this comparison before any further send. A delayed ciphertext or failed decryption alone does not establish a split. Compare [epoch authenticators](https://www.rfc-editor.org/rfc/rfc9420.html#section-8.7) on trusted displays if in doubt. Equal heads with incompatible authenticators require investigation.

## Evidence without old secrets

Retain a rolling, locally encrypted record from a verified checkpoint. It includes that checkpoint's public ratchet tree, GroupContext, interim transcript hash, approved identity bindings and the exact [AuthenticatedContent](https://www.rfc-editor.org/rfc/rfc9420.html#section-6) for each installed Commit and its referenced proposals. Keep only public verification material. Exclude application messages, leaf secrets, epoch secrets, skipped keys, Welcomes and attachment keys. Protect the record as sensitive membership metadata. Limit it to 1,024 transitions and 256 MiB per group. Advance the base only to another locally verified checkpoint before eviction. A larger gap can require manual review.

Start at the newest exact locally established checkpoint shared by the paths. Never take a remote tree or roster as the root of trust. Use an MLS provider to check a detached public transcript as follows.

1. Check each original sender's MLS signature with the authenticated parent context and its leaf key. Require the original private-message wire format, the right group, next transition, permitted sender, exact proposal references and [allowed change](groups.md#what-can-compete). Recheck credential bindings and authorizations at each step.
2. Recompute the public tree, path checks available to an observer, context, [transcript hashes](https://www.rfc-editor.org/rfc/rfc9420.html#section-8.2) and derived roster. Verify every advertised checkpoint through the offered tip. Reject missing steps, altered references, mismatched contacts or an unsupported profile. Cross-check each parent against previously accepted local evidence. Never trust a verification key merely because the remote peer supplied it. Do not act on a partially checked path.
3. These records verify signed actions. They cannot establish that a remote device decrypted its path, checked a confirmation MAC, saw every change or still holds usable state. Never feed them into the live MLS receiver, derive secrets from them or use them to open files. Only a normal verified Commit or a [checked Welcome](#replace-a-stranded-leaf) can install state.

## Decide and reconcile

For a genuine split, ignore the shared prefix. Compare the **first different children** of the common checkpoint using [the same order as concurrent changes](groups.md#choosing-one-successor). An ordinary removal outranks an admission, which outranks key maintenance. Equal classes use the lexicographically lowest full author ID. If the same author issued distinct Commits from one parent, stop for review. A purported child with conflicting confirmation evidence also requires review. Prefer the entire winning path through its current tip, regardless of relative length. For multiple paths apply the rule at every split. An unavailable preferred history cannot be replaced by whichever peer answers first.

1. **Reconcile removals first.** Collect the identities targeted by ordinary removals on every verified divergent path. Retain those obligations across syncs and crashes. A still-authorized administrator on the continuing history removes every such identity still present with ordinary MLS Removes and a fresh path. Batch compatible removals. A same-identity [leaf repair](#replace-a-stranded-leaf) is key maintenance. It never cancels a removal. Keep sends blocked until all known removals are satisfied. If this would remove every administrator, invalidate the sponsor or conflict with an explicit later readmission, require review.
2. **Keep additions scoped.** Keep admissions already on the continuing history subject to the removal rule and existing roster review. An addition exclusive to a discarded history gets no automatic seat. Preserve the request for a fresh invitation and approval. Never union rosters. A device that has not approved an unfamiliar audience must review it before sending. A split involving a direct-to-group expansion requires both original participants' existing evidence of consent to the exact winning expansion. Otherwise keep the direct boundary closed.
3. **Restore continuing members.** Keep devices already on the chosen history in place. For each stranded device use the replacement below. Only a common, continuously authorized administrator with live state on the chosen history can sponsor a repair. No particular administrator is assigned. A member absent from that history cannot use recovery to join.
4. **Record the result.** Keep the chosen lineage, discarded branch identifiers, outstanding removals and consumed reservations in rollback-protected local state. Do not reopen a discarded path on replay. On new evidence repeat comparison, carrying outstanding removals forward. Redo a losing refresh with fresh material. An explicitly approved later readmission needs an ordinary invitation and cannot be inferred from delayed evidence.

## Replace a stranded leaf

Use [RFC 9420 §§12.2–12.3](https://www.rfc-editor.org/rfc/rfc9420.html#section-12.2). One ordinary Commit removes the old leaf and adds the same client with fresh keys. This is the sole exception to the ban on a Remove and Add in one Commit. Use it only for a device continuously present from the common checkpoint on both paths with the same verified identity, working epoch and privileges. The usual case keeps the same kind. A direct conversation can become a group only after the separate expansion checks above. A group can never revert to direct. Neither an identity change nor a replacement device qualifies.

1. After removal reconciliation, the returning device selects one eligible sponsor. Require the local head to be the verified tip of a divergent path. A peer on a prefix catches up normally. Bind a single pending reservation to both observed heads, the sponsor, unchanged policy and kind, exact target roster and credential bindings, local policy revisions and fresh exchange ID. Require the ordinary contact checks. Decline if closed, removed, blocked, disputed or superseded. Generate a fresh single-use MLS KeyPackage, including fresh leaf signing, leaf encryption and init keys.
2. In the signed [KeyPackage extensions](https://www.rfc-editor.org/rfc/rfc9420.html#section-10) require private-use type `0xF102` exactly once, advertised in the leaf's capabilities. Its 185 bytes are `01 || groupID[48] || targetEpoch[8] || targetConfirmedHash[48] || sponsorI[48] || exchangeID[32]`. Prohibit it in ordinary invitations. Use [the normal package validation and erasure rules](groups.md#joining-and-removing-members). The request can be automatic for a previously approved audience or a strict subset. Obtain review for any expansion of trust.
3. The sponsor verifies the request and the still-current target. Include exactly one inline Remove of the requester's existing leaf and one inline Add of that package, a fresh UpdatePath and no other changes. Every receiving member checks the exact parent binding, signer, old and new identity and working epoch, unchanged identity set, privileges and kind. The sponsor cannot replace itself. Admit the Commit under the normal ordering rules. Only after local acceptance return its signed transition evidence and matching Welcome privately to the requester.
4. Verify the evidence as the exact next step from the reserved target. Recheck both local and target conditions. Stop and erase the discarded live MLS state before joining. Keep only the protected pending reservation, public evidence and permitted local history. Enforce [group ID uniqueness](https://www.rfc-editor.org/rfc/rfc9420.html#section-12.4.3.1) by ending local participation in that view first. Never operate two live copies. Verify the Welcome normally, including package reference, GroupInfo signer, group ID, profile, tree, context, confirmation, exact expected successor and own new leaf. No external join or state copy.
5. Atomically consume the reservation, install fresh state and retain a visible local boundary. Protect the handoff against interruption. Retry only the same pending result after a crash. Never reactivate discarded secrets. A head change before submission requires a fresh comparison and package. If a previously submitted repair may have succeeded, check its result before retrying. An accepted repair can be followed by normal catch-up.

Bind replay tracking and display to the full group and transcript lineage. A fresh join can land at a lower numeric epoch than a longer discarded path. Never lower local storage revisions or reuse a generation. Keep previously displayed messages on their original side of the boundary under the local retention policy. Never merge message streams, grant earlier keys, backfill replies, transfer a pending attachment key or automatically resend plaintext.

## Peer exchange

Use application type `07` only in a separate, healthy, personally verified direct MLS chat between the two peers. Prefer the direct channel used for the original group invitation if it still qualifies. Never use the partitioned group to authenticate its own recovery. Require both peers to be current members of the affected group in the sender's view. Exchange evidence only for periods when both peers were members. A group-only approval cannot open a personal channel. Without an independent route, wait for a verified peer handoff or [establish a separate direct channel](groups.md#joining-and-removing-members). This also applies if the target itself is a direct chat. No public broadcast, external directory or automatic use of Archive.

Each part uses the normal application prefix with a fresh message ID. The remainder is below, using [the usual binary conventions](history.md#1-identity-and-authority). A point is `u64(epoch) || confirmedTranscriptHash[48]`. The group ID is in every part.

```
body   = groupID[48] || exchangeID[32] || op[1] || u32(total) || u32(offset) || part
record = u16(proposalCount) || proposal[0] || ... || proposal[last] || commit
```

Each proposal or commit in a record is a `u32` byte length and one exact MLS AuthenticatedContent. Include only referenced proposals in reference order, at most 256. Inline proposals stay inside the Commit. Enforce MLS object bounds and exact consumption.

| Op | Complete logical payload | Direction |
| --- | --- | --- |
| `01` Probe | Empty | Requester to peer |
| `02` Heads | `u16(count)` followed by 1–1,025 consecutive points, oldest to current | Peer to requester |
| `03` Fetch | Common point then advertised tip | Requester to peer |
| `04` Path | `u16(count)` followed by 1–1,024 records after the common point through the tip | Peer to requester |
| `05` Replace | One raw bound KeyPackage | Returning requester to continuing sponsor |
| `06` Result | One record then one complete MLSMessage containing the Welcome | Sponsor to returning requester |

Start with a fresh random 32-byte exchange ID per request. Bind the exchange to the authenticated direct channel, peer IDs, affected group, starting local head and exact advertised tip. Each side probes independently. Require reciprocal current comparisons and verified paths before sponsorship. If removing members advances the target, compare again. Only the returning requester moves on to Replace and only the named sponsor returns Result. Match responses to the outstanding operation. Abandon superseded exchanges and reject replay. Persist completed request IDs and exact pending output for idempotent retry. Never run a second replacement for the same request.

Total and offset count bytes of one logical payload. Split at 65,536-byte boundaries, with only the final part allowed to be shorter. The empty probe has one empty part at offset zero. Use checked arithmetic. Require consistent totals, aligned offsets, exact part sizes, no overlaps and complete coverage before decoding. Accept identical retries once. Limit each transfer and aggregate staged data to 256 MiB per group. Apply backpressure before exhaustion. Reject unsolicited transfers, unknown codes and trailing bytes. Keep control data private, out of chat history and out of backups. Handles and credentials remain subject to local policy.

## Limits and release tests

Convergence needs eventual exchange of the relevant evidence, a live preferred history, an eligible sponsor, a stable period to complete repairs and functioning independent peer channels. Continuous changes can starve a retry. There is no guarantee that everyone has seen the same set or that an unseen branch has stopped sending. On ambiguous authority, absent state, contact conflict, missing evidence or no trusted sponsor, keep affected work on hold. A fresh conversation is an explicit last resort. [Changing profiles or losing identity trust](transitions.md) still requires independent verification.

This approach avoids retaining decryption state for rollback. [RFC 9750 §§5.2.2–5.3](https://www.rfc-editor.org/rfc/rfc9750.html#section-5.2.2) describes the tradeoffs of waiting, retaining prior states and trusting recovery inputs. [Decentralized MLS draft 03](https://datatracker.ietf.org/doc/html/draft-kohbrok-mls-dmls-03#section-6) changes the key schedule and still retains some secrets. Keys instead pays for public evidence storage, personal channels and new packages for stranded members.

Before release, require independent review and two real providers. Rehearse equal and unequal forks, third paths, dropped replies, replay, a missing sponsor, sponsor removal, contact rotation, simultaneous repairs, interrupted handoff, lower-numbered fresh joins, hidden branches, roster review and control transfer limits. Verify person-by-person access before, during and after repair. [Policy checks](conformance/README.md#conversations) cannot establish provider interoperability, live convergence, secure erasure or crash safety.
