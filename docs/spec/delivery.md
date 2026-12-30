# Ask before sending bytes

**Delivery 02 (D2) · network admission.** Bob can refuse an upload before reading the file. He decides which senders may ask, how much work to do and how many bytes to accept. A service holding ciphertext while Bob sleeps makes its own decision. Neither decision changes Bob's sigchain.

## Three questions

| Question | Evidence | What it permits |
| --- | --- | --- |
| Who may spend resources here? | One current private upload route, a single-use challenge and a signed request | At most one bounded transfer to this receiving hop |
| Who made the content? | [S3](messages.md#signed-content) or the authenticated [MLS descriptor](messages.md#descriptor-and-object) and its original context | A decision about the author and the expected bytes. An unsigned Archive has no author proof. |
| May we use it now? | Exact length, digest, complete object checks and the [current release decision](transitions.md#one-release-check) | Only the approved use at that destination |

An uploader can be a courier. A copied document is replayable. A valid signature by a newly invented key gives no right to store, forward or process anything. A route never certifies a person, a device grant or group membership. Keep these checks separate even when Alice is both uploader and author.

### When to use D2

- Opening a local file, comparing a contact, signing offline and reading a user-selected website need no upload route. Enforce local input, work and storage limits. A user-initiated fetch has a specific source, a finite response budget and a separately authorized destination. Never let incoming data select a new fetch destination.
- Use D2 on each receiving hop for a network push of a file, for queued or relayed uploads, for multipart transfers and for any larger object. Authorize each destination independently. A deposit gives no right to forward. No anonymous first upload. Provision a private route first or exchange a file by choice.
- A live peer may explicitly preallocate one small control or ordinary MLS frame, at most **8,192 bytes** including framing, on an already authenticated, replay-protected channel. Charge the whole allowance and a job before reading. Require one preselected type, exact framing and the normal object checks. This exception cannot carry file data, split a larger object, enqueue, fan out or open another stream. Bound the total across frames and connections. A failed D2 exchange never becomes an inline send.

## One private route

For a push, the receiving endpoint or optional service authorizes one uploader for one destination and purpose in an authenticated, confidential setup. The uploader generates a fresh [ML-DSA-65](history.md#signing-provider-contract) pair for this route. The receiver pins the raw public key and chooses a unique random 32-byte route handle. Bind it locally to the receiving service, authenticated sending principal, ultimate destination, direction, allowed object type, limits, expiry policy and a monotonic authorization revision. For direct contact, compare the setup privately. A service may instead accept private provisioning from the destination's authorized operator. The choice of channel and provisioning is a deployment responsibility. Without that assurance disable pushes.

Use a different pair and handle for each route. Never derive either from a long-lived identity. Never reuse an owner, device, MLS or Archive key. No device certificate, owner ID, sigchain, roster, group name or proof of account control is sent to provision a relay. No grant, history event or extra device list is created. The same route links its uploads. A hop also observes size, timing, network peers and repeated object digests. Rotate by closing the old route and provisioning a new one. A lost route key may spend its remaining allowance until closure. Close associated routes when learning of a lost device and tell each affected service privately. An opaque service cannot infer which route was affected from a public snapshot. An endpoint that learns a registry removal after Ready must repeat the release check and stop dependent work before the next handoff. Never ask a relay to discover slots or handle V.

Use the same confidential authenticated session for Challenge, Request, Ready and the transfer. Verify the expected endpoint, peer and route on that session. Require replay protection, a fresh session binding and ordered, independently bounded control and data records. No early application data or [TLS 0-RTT](https://www.rfc-editor.org/rfc/rfc8446.html#section-8). One outstanding attempt per session. Never transfer an admission to a new session. Treat a proxy that terminates the session as a receiving hop.

## Exchange

Use [binary conventions](history.md#binary-conventions), pure ML-DSA-65 with the [normal signing rules](history.md#verify-before-decoding) and full SHA-384. All lengths below count binary octets. No compression, armor, optional fields, transport headers, paths or URLs in the object. The kind and parser are fixed by the route before any request arrives.

```
Q         = 02 || kind[1] || route[32] || ticket[32] || u64(expires)
Challenge = Q || u64(limit)                              # 82 bytes
P         = Q || u64(wireBytes) || H(object)[48]         # 130 bytes
Request   = P || Sign65(routeSecret, D("delivery") || P) # 3,439 bytes
Ready     = 02 || 01 || ticket || H(D("ready") || P)    # 82 bytes
```

Ready is authenticated **by the same channel**. Its hash binds the exact request prefix. A bare hash or a status code is never permission. The ticket is the receiver's fresh random 32-byte single-use identifier, independent of the route. Bind it to the exact Q, limit, session, principal, direction, destination, current route revision, local policy and deadline. The receiver enforces its stored limit, even though the uploader signs only the requested size. The receiver sets a short finite lifetime suitable for the proposed transfer. Use whole Unix seconds for expires, enforce `now < expires` and a nonextendible local monotonic deadline. Cancel on clock uncertainty, rollback, restart or loss of session state. No online lease applies to an identity, document or saved Archive.

| Kind | Exact object committed by P | Before Ready, after Request | After Ready |
| --- | --- | --- | --- |
| `01` | Attached S3, `S \|\| M`, only to the intended reader | The 5,512 bytes of S | Exactly M |
| `02` | One binary A2 Archive | Nothing | Entire Archive |
| `03` | One opaque C2 attachment blob | Nothing | Entire blob |
| `04` | One preauthorized bounded control object, such as a contact, an MLSMessage or one recovery part | Nothing | Entire object |

`wireBytes = len(object)`. Include all inner headers, signatures, slots and tags. Exclude D2 and channel framing. In kind `01` count S exactly once. No other kind can carry an attached document. A relay may handle only authorized ciphertext. Keep sensitive controls end-to-end confidential. Never hand a relay private evidence, an S3 document, the C2 descriptor or plaintext. An unsupported protected route is unavailable.

1. **Offer.** The receiver applies the [resource limits](#resource-limits) before issuing a Challenge on an eligible session. No caller-supplied key lookup, proof fetch, callback or application prompt precedes authorization. Bound outstanding challenges as well as active transfers. Choose the smaller of all applicable object and local limits. The sender checks the session, exact type and route, deadline and limit against an immutable prepared object. Recheck authorization before releasing even its digest. Sign only the exact P for this ticket.
2. **Ask.** The sender transmits the fixed Request, plus S only for `01`, then stops. This is at most **8,951 bytes**. Grant no body credit yet. Bound the control exchange itself by immutable length, verification allowance and time. On the bound session atomically spend the challenge on the first attempt, including a failed attempt. A different session cannot redeem or cancel it. A duplicate earns no work, no second Ready and no second allocation. Abort early body data, extra control bytes and pipelining. Do not drain them.
3. **Check.** Require exact control size, active session, unchanged route and policy, matching Q and a size within the local bounds. Use fixed comparisons only for rejection. Never allocate by the declaration. For a receiving chat member also compare the preapproved blob commitment. Charge verification work. Verify the signature on the original P with the single pinned route key. Never look up a key supplied by the requester. Then apply the [type checks](#object-checks), including the author's header for `01`.
4. **Reserve.** Recheck expiry, authority, policy and capacity after verification. Atomically reserve bytes, slots, work and any storage for this ticket across concurrent workers. Only then send Ready and allow at most the remaining byte count. The sender checks the exact Ready on the same session and rechecks its pending release. Withhold the body on silence, refusal, a changed decision or any mismatch.
5. **Receive.** Stream under the reservation to private staging with bounded memory. Check progress and deadlines throughout. Require the exact count, end of that single object stream and H(object), including any S received earlier. Check all applicable inner protections independently. Recheck current authorization and policy before a single atomic handoff. A successful deposit remains charged until deletion. An opaque receipt says nothing about delivery, authorship or acceptance by another peer.
6. **Stop.** On error, interruption, cancellation, changed authorization, slow progress or expiry, stop receiving, withhold output, discard incomplete bytes and release the reservation exactly once. Keep charges for attempts and work. Never resurrect a spent ticket. Invalidate the session's tickets on close and reclaim abandoned reservations before accepting new work after a crash. A retry requires current authorization, fresh capacity, a new ticket and a new delivery signature over the same immutable object. It never signs a stored document again or emits a new MLS generation. An uncertain prior deposit requires reconciliation before another handoff. Inner replay and deduplication rules still apply.

## Object checks

- **Attached.** Require `5512 ≤ wireBytes ≤ 5512 + 2^36`. Before Ready verify [S3](messages.md#signed-content), its approved identity and exact grant, live authority, standalone mode, binding, consent and `wireBytes = 5512 + L`. After Ready check both H(M) and H(S || M) in one pass. A detached signature is itself one bounded control. It cannot authorize a later upload of an original.
- **Archive.** Require 1,199–68,720,568,231 bytes. This upper bound includes 32 slots, S3, 64 GiB of content and 65,537 tags including the header tag. A reader checks the exact [A2 length](messages.md#opening-an-archive) from its first 15 bytes before expensive work, then authenticates the separate 5,528-byte signed record when present. At a direct reader limit initial credit to the bounded header and that record. Withhold credit for original file chunks until the author decision. The outer header is untrusted. A relay only needs the D2 checks. If the recipient requires the document author's identity before accepting any ciphertext, decline this kind. Publishing the inner signature would identify the signer.
- **Attachment.** Require 16–68,720,525,312 bytes. The receiving client first accepts the [130-byte descriptor](messages.md#descriptor-and-object) inside MLS and approves this file. Require exactly its H(blob) and `L + 16 * max(1, ceil(L / 1048576))` bytes before Ready or a fetch. Verify the same original context, tags, expiry and digest before saving. An explicitly budgeted ciphertext deposit at an offline recipient's chosen spool can precede that recipient's decision. Queue the encrypted descriptor first. The spool never receives its plaintext or decides group membership. A deposit alone never triggers a download.
- **Control.** Require 1 byte through the smaller of 16 MiB and the selected type's own limit. Bind one exact parser and purpose at setup. Never use this kind to evade the other three. An unsolicited subobject cannot create an obligation to fetch, allocate, replay history, repair a group or reply. Enforce aggregate limits across [reassembly and evidence](reconnect.md) even when each part fits.

A receiving client that **pulls** an already authorized object applies equivalent response limits. Reserve before requesting, restrict the exact source and object, check any expected size and digest, stop on excess and recheck before release. For a direct S3 download allow only the fixed S first. A fetch response cannot open an upload route. If a transport cannot enforce the necessary bounds at its first buffering hop, disable that path.

## Resource limits

[MLS describes denial of service as an application concern](https://www.rfc-editor.org/rfc/rfc9420.html#section-16.11). A valid key holder can also overload a receiver. Apply the following rules at the first network boundary, on the service, on the receiving device and on internal queues. Limits are local ceilings, never entitlements. Implementations must choose and test finite values before enabling a path.

| Stage | Required controls |
| --- | --- |
| Before authentication | Validate return reachability before a substantial response. Limit connections, handshakes, streams, idle time, header bytes, queued jobs and failed attempts by source and in aggregate. Charge setup, invalid and cancelled work. Never use an unverified ID to debit another principal. |
| Before expensive work | Bound concurrent and sustained signature checks, key decoding, KEM opens, MLS generations, proposal processing, public replay, recovery parts and external requests. Admit only within global, authenticated sender, route and destination limits together. Enforce minimum progress, idle and absolute deadlines. No unbounded waiting queue. |
| Before storage | Reserve peak simultaneous bytes, including ciphertext, staging overhead, metadata, protected plaintext, temporary copies and an operating reserve. Bound objects and outstanding jobs even for empty files. No preallocation solely from a declared length. Preserve space for withdrawals, deletion and recovery. |
| Before sending | Bound reads, responses, recipients, retry count, queued lifetime and total egress. Count each downstream copy and all pending destination obligations even for deduplicated bytes. Reauthorize every handoff. Require separate limits for recovery work. Coalesce repeated failure notices. |

Keep small, uniform refusals. Do not reveal another user's routes, quotas or object presence. Never put tickets, private headers, content digests, sender identifiers or secrets in URLs, error bodies or routine logs. Bound telemetry and pending UI prompts. Evict disposable staging first. Never discard withdrawals, replay state, unresolved evidence or policy blocks to make space. Stop affected work safely if those cannot be preserved.

For example, a service with 64 MiB of usable staging left cannot issue two reservations of 40 MiB, even if both signatures verify. A 13-byte chat file costs 29 blob bytes and the fixed exchange, plus the original MLS message, processing and storage overhead. The [vectors](conformance/README.md#delivery-before-data) use a 4,096-byte grant ceiling and a 120-second example deadline. Neither number is a network-wide policy.

### Transport and limits of protection

Use separate bounded control and body handling. Configure the edge, reverse proxy, request reader and worker **before** buffering or decompressing. Disable automatic body spooling and request decompression. A transport can use a separate authorized stream and [flow control](https://www.rfc-editor.org/rfc/rfc9000.html#section-4). [HTTP 100 Continue](https://www.rfc-editor.org/rfc/rfc9110.html#section-10.1.1) alone cannot enforce this exchange. A client can send bytes without waiting. Drop or reset unapproved input at the first hop and charge it. Never wait for EOF without a deadline.

These rules limit work and retained bytes. They cannot prevent traffic from reaching a link, guarantee fair service through a malicious relay or stop an authorized recipient from copying a file. Operators still need capacity planning, upstream filtering and [resource consumption testing](https://api-security.owasp.org/editions/2023/en/0xa4-unrestricted-resource-consumption/). Before release, measure peak memory, disk, CPU and egress with simultaneous valid and refused attempts, early data, stalled readers, restarts and lost responses through the actual deployment path. The [model](conformance/delivery.rs) checks decisions in memory. Operating limits require separate measurement.
