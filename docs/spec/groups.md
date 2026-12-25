# Group conversations

**Experimental profile 01.** Give each group one [Messaging Layer Security (MLS) group](https://www.rfc-editor.org/rfc/rfc9420.html). One member sends one encrypted application message. The delivery service distributes identical bytes to the current roster. No sender needs an active pairwise session or a prekey per reader. The service still does work proportional to the number of recipients. Membership updates and new-member downloads are more expensive than ordinary messages.

Target **2–256 distinct public identities, one active device each**. A creator starts alone. A group reduced to one member may only add members or close. Adding a third person to a direct chat creates a fresh group with explicit invitations. Never copy the direct transcript, share a ratchet, or silently change the audience. Group messages use MLS sender generations and epoch changes. They do not run 255 Triple Ratchets.

## Cryptographic profile

Use MLS 1.0 per [RFC 9420](https://www.rfc-editor.org/rfc/rfc9420.html) with the [RFC 9750 architecture](https://www.rfc-editor.org/rfc/rfc9750.html). Require exactly [draft-ietf-mls-pq-ciphersuites-09 §2.9](https://datatracker.ietf.org/doc/html/draft-ietf-mls-pq-ciphersuites-09#section-2.9), proposed suite `0x0020`. It combines ML-KEM-768 and X25519, HKDF-SHA384, ChaCha20-Poly1305, SHA-384 and ML-DSA-44. Use that draft's HPKE inputs, signature encoding and MLS labels, independently of the file profile. No fallback to a classical suite or ad hoc substitution. If unsupported, disable group creation and joining. Review assignment and any changes before release.

This is a deliberate exception to ML-DSA-65 for Keys signatures. Suite `0x0021` provides ML-DSA-65 but uses pure ML-KEM-768. The draft's hybrid suite keeps both KEM components at the cost of a separate ML-DSA-44 key and a lower signature parameter set inside MLS. Keys authorizes each fresh MLS signing key with the existing ML-DSA-65 content key. This does not raise the security level of individual MLS signatures.

### Device credentials

Use [MLS basic credentials](https://www.rfc-editor.org/rfc/rfc9420.html#section-5.3) with exactly the following 3,438 bytes as the opaque identity. K, I, D and H follow the [Keys encoding](history.md#1-identity-and-authority). The working epoch is a Keys history hash. The MLS epoch is a separate group counter.

```
P = K[32] || 01 || I[32] || workingEpoch[32] || H(leafSignaturePublicKey)[32]
credential = P || ML-DSA-65.Sign(contentSecret, D("mls-leaf") || P)
```

Obtain the candidate identity and authorized key independently from the selected contact or a bounded roster supplied for review. Check K, length, version and signature before reading the rest of P. Match I, epoch and the exact MLS-encoded leaf signing public key hash. Require the corresponding MLS signature checks too. No directory label, server account or possession of a Basic credential alone grants membership. Reject duplicate identities, duplicate leaf keys, expired packages, unsupported capabilities and any unexpected suite. Generate separate MLS signing, leaf encryption and init secrets. Never reuse Queued prekeys or application secrets.

MLS framing and tree processing require a bounded protocol decoder. Use an established provider for all TreeKEM, transcript, proposal, path, signature, key schedule and confirmation checks. Isolate speculative decoding from committed state. Never interpret application bytes, act on proposed changes or display a sender until all relevant authentication and policy checks pass. The external Keys signature wrapper for direct sessions does not apply to MLS frames.

## Creation and permissions

Define a canonical policy manifest. Use unsigned big-endian fields, 32 random bytes per group, and 1–8 strictly increasing distinct identity IDs as administrators. Include the creator. The random value makes a new group even with the same administrators.

```
policy = 01 || random[32] || u8(adminCount) || adminI[0] || ... || adminI[last]
group_id = H(D("mls-group") || policy)
```

Distribute the policy with every invitation. Pin it by recomputing the authenticated MLS group ID. An administrator has powers only while an active leaf with that ID exists. A removed administrator regains that role on re-add, so require a warning and explicit approval. Reject duplicate targets, self-removal by the committer and removal of the last active administrator. Changing the administrator list requires a fresh group and fresh invitations. Group names and avatars are local labels in this profile. Always show the verified roster.

- Any member may post, issue a self-update and commit a path-only refresh. Only an active administrator may commit additions or removals. A member can request departure, stop locally and erase state immediately. Removal from the shared roster takes effect at a committed Remove. A departing member cannot force a service to deliver it.
- Use MLS PrivateMessage for normal handshakes and application messages. Permit only inline Add and Remove proposals in membership commits, plus an authenticated UpdatePath from the committer. Use a fresh path for every commit. Permit a member's own path refresh without proposals. No simultaneous removal and re-add of one identity. Exclude external commits, external senders, resumption, PSKs, reinitialization and arbitrary extensions. Include the standard ratchet tree in the authenticated GroupInfo for Welcome.
- Default to a fresh path update on the first active send after 24 hours without a local update. Serialize competing commits as below. Fresh paths help restore confidentiality after temporary state exposure. Recovery of a compromised member requires that member to contribute fresh uncompromised key material or be removed. Epoch changes alone give no universal healing time.

## Joining and removing members

1. **Invite and consent.** Deliver a proposal to the intended member via an existing authenticated channel, such as a direct session or signed Queued file. Show the inviter, policy, group ID and intended roster. On approval generate a fresh, single-use MLS KeyPackage for that group. Return it over the authenticated channel. The inviter checks the expected identity and every credential. For first creation the creator is the administrator. A recipient can be offline while the Add commits.
2. **Consume the package.** Use the RFC KeyPackage reference for deduplication. Limit package lifetime to seven days. Keep its private material in protected single-device storage, outside backups. Never offer a last-resort package. Atomically reserve it for one pending join. Require a new package for a new attempt after abandonment. Erase the init secret on successful join or expiry. Reject unsolicited Welcome, replay and wrong-group delivery.
3. **Commit, then welcome.** The administrator commits the exact approved additions and supplies each matching recipient with the MLS Welcome, policy and roster references only after winning the epoch transition. The joiner verifies GroupInfo, ratchet tree, confirmation, authorized signing administrator, group ID, expected own leaf and approved roster. Check all current Keys authorizations. Require renewed consent on any roster change before releasing messages. Keep the verified join epoch as the lower history bound. New members receive no earlier secrets or history.
4. **Remove.** Freeze local sends when a removal is requested. Submit and verify a Remove commit with a path excluding the removed leaf. Show “Removal pending” until ordered and authenticated. New messages must use the new epoch. Reconfirm pending text and attachments against the new roster. A removed member can still read earlier content and any old-epoch message sent by a stale peer. Server access controls cannot revoke copies already delivered.
5. **Replace a device.** Never copy group state or sender counters. Remove the old leaf, then join with a new package and fresh credentials in a later commit. A working epoch change, retirement or reported loss freezes that leaf for current use. Other authorized administrators may still remove it. If no active administrator can recover the group, form a fresh one and verify its roster independently. Never treat a rejoined device as entitled to earlier plaintext.

## Ordering and offline delivery

Use a store-and-forward service with an append-only ordered stream per group. Identify items by `H(D("mls-item") || MLSMessage)`. Maintain a durable cursor, current MLS epoch, confirmed transcript hash and roster in the client. The service receives ciphertexts and routing metadata. It can observe membership, timing and sizes, delay delivery and present split views.

1. Submit the parent epoch and exact MLS bytes. Deduplicate identical submissions. Atomically order application messages and accept at most one successor commit per parent epoch. Reject a stale parent and return the current stream position. A send is pending until the exact bytes appear in the client’s verified stream. Treat gaps as blocking. Never send a Welcome from a losing commit.
2. A client stages outbound commits until it sees the exact ordered echo. If a different valid commit wins, discard the proposal state, apply the winner and reconsider the user's intent against the new roster. Never replay an old commit in a new epoch. Never silently encrypt previously composed text for added members. If commit inclusion is uncertain, reconcile by item ID before issuing another.
3. Persist sender generation advancement and exact outbox bytes before release. On receive, verify parent state, group ID, epoch, sender, MLS authentication, roster policy, generation and application limits on a private copy. Commit cursor, accepted item ID, secret consumption and next state atomically before rendering. Treat a local outbound echo using the recorded item ID. Never decrypt an own echo by retaining old message keys. Reject duplicate delivery. A malformed item cannot advance MLS state.
4. Catch up on reconnect in stream order, including intervening commits. Process historical events using the authorization at their installed epoch, display them as historical and refresh current identities before new use. Erase obsolete epoch keys after processing the ordered boundary. Reject late old-epoch ciphertext. Hold at most 64 out-of-order items or 8 MiB per group and fetch missing items. Limit staged generation skips to 128 per sender and 1,024 per group. Erase any skipped keys at the epoch boundary or after 24 hours, whichever comes first.
5. Retain a 30-day encrypted backlog subject to 256 MiB per group. A client missing irretrievable commits, detecting rollback or seeing divergent authenticated transcripts at the same epoch must suspend. Compare the group ID, epoch and MLS epoch authenticator independently with peers. Rejoin from a fresh package after resolving a gap. Recreate the group on an unresolved fork. A single ordering service cannot guarantee global consistency or availability.

### Freshness and performance

Before joining or committing, verify all resulting public identities with [witnesses](witnesses.md). For a removal, verify the current committer and surviving roster without requiring a removed identity to cooperate. During active use refresh the roster in parallel within the 30-second authorization window. Share each verified identity result across active groups for that window only. Require current results for the full roster before sending. Check the sender and local device before presenting a current authenticated message. Block current use on missing quorum or stale membership, allow catch-up and queue intent. Neither peer presence nor proof-site traffic per message is required for pinned IDs.

For a full 256-member refresh, [batch checks](witnesses.md#batch-checks-for-active-conversations) reduce seven operators’ combined response bodies from about 5.9 MiB to 93 KiB. Requests add about 56 KiB. These estimates exclude transport and history catch-up. They have not been benchmarked. Batching reveals associations between contacts to each operator. Refresh only active groups, coalesce duplicate checks, bound concurrency and measure this cost before choosing the release size limit. MLS removes per-recipient encryption work for ordinary messages. Witness lookups and service fan-out still scale with membership.

## Content and limits

Use MLS application data `01 || u8(type) || messageID[32] || body`. Generate a fresh random message ID per event. Deduplicate by group, sender and ID. Type `01` carries 1–65,535 bytes of UTF-8. Type `02` is a reply with a 32-byte parent ID then text under the same limit. Unknown parents display as unavailable. Never fetch previous epochs to fill a reply. Type `03` is a request to remove the authenticated sender, with empty body. Require an administrator's actual commit before changing membership. Use empty MLS authenticated data. No application data in Welcome or handshake extensions.

Cap received application frames at 128 KiB, KeyPackages at 64 KiB and handshakes, tree imports and Welcome at 16 MiB each before decoding. Reject larger inputs. Keep secret state device-bound, encrypted and excluded from backups. Use the same lock, durable deletion and rollback rules as [direct sessions](sessions.md#delivery-and-lifecycle). No automatic transcript backup, read receipts, group history export or file-key fan-out. Large attachments require a separate reviewed format. Never switch a group send to Archive or broadcast a set of direct messages on failure.

## Release gate

Require two interoperating implementations of this exact draft suite, plus load tests at 2, 32 and 256 members. Exercise simultaneous commits, offline joins, offline removal, stale sends, leave requests, hidden forks, recovery and multi-epoch catch-up. Confirm a joiner cannot read a pre-join message and a removed device cannot open a post-removal message. The [fixture checks](conformance/README.md) cover Keys policy and credentials only. MLS interoperability, queue durability and erasure remain unverified.
