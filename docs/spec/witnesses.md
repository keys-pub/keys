# Public history and independent witnesses

A valid signature cannot tell a client whether a newer event exists. Public identities use **five matching fresh receipts from seven independent witnesses**. Each witness stores and serves full public histories. A directory is a search index and optional mirror. A known identity can still be checked when the directory and two witnesses are offline if the remaining five agree.

Provision seven distinct operator origins and ML-DSA-65 public keys with the app, outside the directory. Count each operator once. Use independent credentials, infrastructure and administration. Multiple replicas can serve an operator only with one consistent durable state and one vote. An operator unable to establish its latest committed state must stop voting. No ad hoc replacement, threshold reduction, or combining votes from different trust sets. A deployment needs a reviewed set transition before changing the pinned set.

## Transport

Use authenticated HTTPS with no redirects or credentials, identity content encoding, bounded reads and strict status and media types. `I` in paths is the canonical Bech32m ID. `N` is a positive decimal sequence without leading zeros. Binary bodies are `application/octet-stream`. All origins support the history routes. Only the directory provides discovery. Only witnesses vote.

| Request | Response |
| --- | --- |
| `GET /protocol/1/history/I/roots` | 200 with exactly the 5,856-byte initial descriptor. Recompute I. |
| `GET /protocol/1/history/I/N` | 200 with one [frame](history.md), at most 16,384 bytes. Check ID and position against path. |
| `PUT /protocol/1/history/I/N` | For N=1 send the descriptor followed by one frame, otherwise one frame. Verify, then append atomically against durable state. Return 201 on creation, 200 for a verified identical prefix at the same position, 409 on conflict or gap, 400 for invalid data and 413 for excess length. |
| `GET /protocol/1/users/{service}/{name}` | 200 with a JSON array of at most 100 distinct candidate IDs, at most 16 KiB. Exact lowercase GitHub or HTTPS lookup only. No evidence of ownership, uniqueness or completeness. |
| `POST /protocol/1/check` | Send exactly `I[32] || challenge[32]`. Return 200 with the signed observation below. |

Unknown items return 404. An absence never establishes an empty history, cancels a pin or counts as a vote. Serve only verified data. Witnesses must validate the full history from the initial descriptor before voting. For an already occupied position, verify a retry against the descriptor in force **at that position**. Never overwrite a different signed prefix. Advance a head durably before acknowledging it. Serialize reads of the head with appends for that identity.

## Freshness and replay

For each new identity check generate one fresh random 32-byte challenge and query all seven in parallel. Use a 30-second monotonic deadline from challenge creation. Never import cached receipts into a new round or combine rounds.

```
P = witnessKeyID[32] || 01 || I[32] || challenge[32] || u64(seq) || head[32]
receipt = P || ML-DSA-65.Sign(witnessSecret, D("witness") || P)
```

Use [the common signing rules](history.md#2-verify-before-decoding). The witness signs only its own latest stored head. Require exactly 3,446 bytes, the expected pinned signer ID and version. Authenticate the entire prefix before reading the rest. Require matching I and challenge, positive sequence and exact agreement on sequence and head across five distinct pinned signers. Duplicated receipts count once. An unsupported outlier cannot veto a quorum. A validated conflicting history requires investigation.

1. Obtain a candidate checkpoint from a fresh quorum. Reject a regression or different hash at an already pinned position. If behind, obtain missing frames from **any** witness or mirror and replay in ascending order, starting at the last verified state or R0. This avoids authenticating a new head with a superseded administrator set.
2. Require exact arrival at the observed sequence and hash. Never trust a bare observation as authority to rotate keys. Limit a fetch batch to 256 frames, four concurrent reads and 60 seconds. Bound staging and require explicit continuation for longer histories. Start another check after catch-up if the original round expired. A new target must extend the staged state or trigger conflict handling.
3. Persist descriptor history, frames, current keys, claim, retirement, head and version in one transaction conditional on the starting head. Retry a lost local race. Reject inconsistent reads, gaps, invalid signatures and missing suffixes. Do not replace a known checkpoint with an empty state on restore.
4. Before public encryption, signing, making a Live offer, publishing or taking a Queued prekey, releasing Queued plaintext or resolving a name, require a fresh check of each relevant public identity. Require a matching current post for a name. Recheck if authorization has expired before beginning the operation. Discard stale preparations if a newer state arrives. An operation racing a later publication cannot guarantee instantaneous revocation. Apply these checks to the [MLS roster](groups.md#freshness-and-performance), including both members of a direct chat. The [Triple Ratchet experiment](sessions.md#delivery-and-lifecycle) checks both peers too. Reuse a fresh verification result for a pinned identity only within its original 30-second window. Never extend it on use.

## Batch checks for active conversations

`POST /protocol/1/check-batch` takes a single fresh round for 1–256 distinct pinned IDs in strictly increasing byte order. Use binary bodies and the same seven pinned operators, timing and freshness rules. Reject duplicates and malformed requests. Do not transmit group IDs, administrator roles or names. The simultaneous list still reveals contact associations. Explain this privacy cost before enabling batches. Permit separate single checks if the user declines.

```
R = 01 || challenge[32] || u16(count) || I[0] || ... || I[count-1]
entry[i] = u64(seq[i]) || head[i][32]
P = witnessK[32] || 01 || H(D("batch-request") || R) || u16(count) ||
    entry[0] || ... || entry[count-1]
receipt = P || ML-DSA-65.Sign(witnessSecret, D("witness-batch") || P)
```

Request length is `35 + 32*count` bytes. A 200 response is exactly `3376 + 40*count` bytes, computed from the client's own request. Authenticate the complete signed prefix before decoding the request commitment, count or entries. Require exact request hash and count. Each operator returns its latest durable observation in request order. Exactly 40 zero bytes denotes no observation and casts no vote. Reject other zero sequences. Count **five distinct matching witnesses per identity** independently. Never pool votes across IDs or rounds. Only the IDs reaching quorum and passing history replay are current. A batch provides no atomic snapshot across histories.

## Publication and outages

Use one designated writer per identity for public changes. Review the exact successor, previous head, signer mask and new keys on both signing devices. Each device durably records the proposed prefix before signing and refuses a different successor to that checkpoint. Resolve pending signatures before changing signers or transferring custody. Never automatically rebase two signed successors. Any released, valid frame can be published by a third party.

Check the prior head before signing except at creation. Journal the full frame and any new secrets before transmission. Submit directly to all seven witnesses and mirror to the directory. Retry the same bytes on an uncertain response. A lagging witness can catch up by replaying missing authenticated predecessors. Publication succeeds with verified read-back and five fresh matching receipts for the appended head, even when indexing is unavailable. If a higher head is already final, require verified inclusion of the pending event before resolving it. Treat pending rotation, recovery, withdrawal or retirement as locally blocking immediately.

If a writer crashes after partial publication, another client may relay the same verified extension to lagging witnesses and request a new round. To repair a split vote, fetch the candidate histories from the responding mirrors and verify them from the last common checkpoint. Relay only if every valid candidate is a prefix of one verified history. This repair may proceed before five agree, but confers no current status until a new round succeeds. Never vote for a shorter history or re-sign an alternative to resolve a stalled quorum. Prefer healthy mirrors, bound retries with backoff and expose the result.

| Condition | Behavior |
| --- | --- |
| Five matching witnesses, directory down | Continue by known ID using witness mirrors. Discovery may be unavailable. New Queued sends also need the separate [prekey service](queued.md#2-allocate-once). |
| One or two operators unreachable, remaining five agree | Continue normally. No operator override. |
| Fewer than five agreeing or inconclusive refresh | Show last checked time and head. Queue **intent only** and revalidate before sending. Permit local creation, historical checks and archive opening. No current badge, new public send or automatic offline bypass. |
| Fork, rollback, or inconsistent authorized state | Preserve evidence, freeze public use and investigate. Never choose the longest branch automatically. |

### Why five

Two sets of five out of seven share at least three operators. With at most two dishonest operators and monotone honest storage, a fresh round started after a completed publication cannot certify an older or conflicting view. At least one honest signer common to both would have to regress or equivocate. Availability requires five reachable, agreeing operators. Two withholding operators already consume the entire outage budget. A split write, loss of three operators or widespread network partition can still stall progress. These checks do not stop suppression of an unpublished update or distinguish two valid changes signed by compromised administrators.

Contacting the witnesses reveals which identities are checked. A local-only contact exchanged directly can remain offline, explicitly marked as having unknown freshness. Do not convert a public contact into a local one to work around an outage.
