# Public history and independent witnesses

A valid signature cannot tell a client whether a newer event exists. Public identities use **five matching fresh receipts from seven independent witnesses**. Each witness stores and serves full public histories. A directory is a search index and optional mirror. A known identity can still be checked when the directory and two witnesses are offline if the remaining five agree.

Provision seven distinct operator origins and ML-DSA-44 public keys with the app, outside the directory. Require distinct 48-byte signer IDs K. Verify each receipt under the complete key pinned for its operator. Count each operator once. Use independent credentials, infrastructure and administration. Multiple replicas can serve an operator only with one consistent durable state and one vote. An operator unable to establish its latest committed state must stop voting. No ad hoc replacement, threshold reduction, or combining votes from different trust sets. A deployment needs a reviewed set transition before changing the pinned set.

## Transport

Use authenticated HTTPS with no redirects or credentials, identity content encoding, bounded reads and strict status and media types. `I` in paths is the 88-character [identity ID](history.md#1-identity-and-authority) with HRP `keys`. `N` is a positive decimal sequence without leading zeros. Binary bodies are `application/octet-stream`. All origins support the history routes. Only the directory provides discovery. Only witnesses vote.

| Request | Response |
| --- | --- |
| `GET /protocol/1/status` | 200 with one 4,875-byte [profile status](transitions.md#independent-status-record) signed by release custodians. No lookup ID, credentials or witness signature. |
| `GET /protocol/1/history/I/roots` | 200 with exactly the 3,936-byte initial descriptor. Recompute I and check the full root against any pin. |
| `GET /protocol/1/history/I/N` | 200 with one [frame](history.md), at most 16,384 bytes. Check ID and position against path. |
| `PUT /protocol/1/history/I/N` | For N=1 send the descriptor followed by one frame, otherwise one frame. Verify, then append atomically against durable state. Return 201 on creation, 200 for a verified identical prefix at the same position, 409 on conflict or gap, 400 for invalid data and 413 for excess length. |
| `GET /protocol/1/users/{service}/{name}` | 200 with a JSON array of at most 100 distinct candidate IDs, at most 16 KiB. Exact lowercase GitHub or HTTPS lookup only. No evidence of ownership, uniqueness or completeness. |
| `POST /protocol/1/check` | Send one [check request](#one-request-for-one-or-more-identities) for 1–256 IDs. Return 200 with one signed receipt. |

Unknown history resources return 404. An absence never establishes an empty history, cancels a pin or counts as a vote. Serve only verified data. Witnesses must validate the full history from the initial descriptor before voting. For an already occupied position, verify a retry against the descriptor in force **at that position**. Bind each occupied I to its exact R0 and first signed predecessor. A conflicting initial descriptor for the same ID returns 409 on publication. Never overwrite a different signed prefix. Advance a head durably before acknowledging it. Serialize reads of the head with appends for that identity.

## One request for one or more identities

Use one format for every check. By default send a separate request with count 1 per identity. With explicit consent, group previously pinned identities into one request to reduce signing and bandwidth costs. This reveals associations between contacts to each witness. Never include group IDs, administrator roles or names. Separate requests can still be correlated by timing and origin.

For each request generate a fresh random 32-byte challenge. Send identical bytes to all seven operators in parallel. Use a 30-second monotonic deadline from challenge creation. Never import cached receipts into a new round or combine rounds. Require 1–256 distinct 48-byte raw identity IDs in strictly increasing byte order. Reject invalid versions, counts, order and lengths.

```
R = 01 || challenge[32] || u16(count) || I[0] || ... || I[count-1]
entry[i] = u64(seq[i]) || head[i][48]
P = K[48] || 01 || H(D("batch-request") || R) || u16(count) ||
    entry[0] || ... || entry[count-1]
receipt = P || ML-DSA-44.Sign(witnessSecret, D("witness-batch") || P)
```

Use the same domains for count 1. A request is exactly `35 + 48*count` bytes. Each operator returns its latest durable observations in request order. A missing history has an entry of 56 zero bytes and casts no vote. Reject any other entry with sequence zero. There is no atomic snapshot across histories.

1. Compute the exact receipt length `2519 + 56*count` from the **local request**. For one ID this gives 83 request bytes and 2,575 response bytes. At 256 IDs the limits are 12,323 and 16,855 bytes respectively. The 16 KiB history frame bound applies only to frames. Check length, pinned signer ID and version, then [authenticate the entire prefix](history.md#2-verify-before-decoding) before reading any body field.
2. Match the signed commitment to the exact request, including its challenge and ordered IDs. Check the signed count. Reject the entire receipt on any mismatch or malformed entry before counting votes.
3. Require **five distinct pinned operators agreeing on the same positive sequence and head per identity**. Deduplicate by operator within the round. Count votes independently for each ID. Different IDs can reach quorum with different operators. An unsupported outlier cannot veto a quorum. Investigate a validated conflicting history.

## Freshness and replay

Enforce [profile status](transitions.md#three-operational-states-and-a-pause) independently. A witness vote cannot reactivate a profile. During migration only, allow publication of `04` or `08` and verification of existing histories. When paused or stopped, issue no receipts and accept no appends. Keep the public status endpoint available.

1. Obtain a candidate checkpoint from a fresh quorum. Reject a regression or different hash at an already pinned position. If behind, obtain missing frames from **any** witness or mirror and replay in ascending order, starting at the last verified state or R0. This avoids authenticating a new head with a superseded administrator set.
2. Require exact arrival at the observed sequence and 48-byte head, replaying from the pinned root or a checkpoint derived from it. For first use, verify the founding descriptor and the full creation predecessor before pinning. Never trust a bare observation as authority to rotate keys. Limit a fetch batch to 256 frames, four concurrent reads and 60 seconds. Bound staging and require explicit continuation for longer histories. Start another check after catch-up if the original round expired. A new target must extend the staged state or trigger conflict handling.
3. Persist the profile, identity ID, descriptor history, frames, current keys, claim, retirement, head and version in one transaction conditional on the starting head. Retry a lost local race. Reject inconsistent reads, gaps, invalid signatures and missing suffixes. Do not replace a known checkpoint with an empty state on restore.
4. Require a fresh check of each relevant public identity for public encryption, signing, publication, KeyPackage allocation, attachment sends and name resolution. Initial publication follows the creation rule below. Require a matching current post for a name. Recheck if authorization has expired before beginning the operation. Discard stale preparations if a newer state arrives. An operation racing a later publication cannot guarantee instantaneous revocation. Apply these checks to the [MLS roster](groups.md#freshness-and-performance), including both members of a direct chat. Reuse a fresh verification result for a pinned identity only within its original 30-second window. Never extend it on use.

## Publication and outages

Use one designated writer per identity for public changes. Review the exact successor, previous head, signer mask and new keys on both signing devices. Each device durably records the proposed prefix before signing and refuses a different successor to that checkpoint. Resolve pending signatures before changing signers or transferring custody. Never automatically rebase two signed successors. Any released, valid frame can be published by a third party.

Check the prior head before signing except at creation. Journal the full frame and any new secrets before transmission. Submit directly to all seven witnesses and mirror to the directory. Retry the same bytes on an uncertain response. A lagging witness can catch up by replaying missing authenticated predecessors. Publication succeeds with verified read-back and five fresh matching receipts for the appended head, even when indexing is unavailable. If a higher head is already final, require verified inclusion of the pending event before resolving it. Treat pending rotation, recovery, withdrawal or retirement as locally blocking immediately.

If a writer crashes after partial publication, another client may relay the same verified extension to lagging witnesses and request a new round. To repair a split vote, fetch the candidate histories from the responding mirrors and verify them from the last common checkpoint. Relay only if every valid candidate is a prefix of one verified history. This repair may proceed before five agree, but confers no current status until a new round succeeds. Never vote for a shorter history or re-sign an alternative to resolve a stalled quorum. Prefer healthy mirrors, bound retries with backoff and expose the result.

| Condition | Behavior |
| --- | --- |
| Five matching witnesses, directory down | Continue by known ID using witness mirrors. Discovery may be unavailable. A new direct chat still needs a [KeyPackage](groups.md#joining-and-removing-members) from the delivery service. |
| One or two operators unreachable, remaining five agree | Continue normally. No operator override. |
| Fewer than five agreeing or inconclusive refresh | Show last checked time and head. Queue **intent only** and revalidate before sending. Permit local creation, historical checks and archive opening. No current badge, new public send or automatic offline bypass. |
| Fork, rollback, or inconsistent authorized state | Preserve evidence, freeze public use and investigate. Never choose the longest branch automatically. |

### Why five

Two sets of five out of seven share at least three operators. With at most two dishonest operators and monotone honest storage, a fresh round started after a completed publication cannot certify an older or conflicting view. At least one honest signer common to both would have to regress or equivocate. Availability requires five reachable, agreeing operators. Two withholding operators already consume the entire outage budget. A split write, loss of three operators or widespread network partition can still stall progress. These checks do not stop suppression of an unpublished update or distinguish two valid changes signed by compromised administrators.

Contacting the witnesses reveals which identities are checked. A local-only contact exchanged directly can remain offline, explicitly marked as having unknown freshness. Do not convert a public contact into a local one to work around an outage.
