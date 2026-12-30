# Keys.pub Protocol 2 conformance examples

Start with the first signature, then add grants. These examples use **public test secrets**. Never use them for real documents or contacts. They exercise a breaking redesign of the draft. No earlier reader is supported.

## Run the checks

From the repository root with stable Rust, run the following.

```sh
cargo test --locked --manifest-path docs/spec/conformance/Cargo.toml
```

The [Rust reader](vectors.rs) derives the expected public keys and checks the [saved examples](vectors.json) offline. No Swift toolchain, service, hardware authenticator or account is required to check the committed vectors.

To produce independent bytes on macOS use Swift with the macOS 26 SDK or newer and [OpenSSL 3.5+](https://docs.openssl.org/3.5/man1/openssl-genpkey/#ml-dsa-key-generation-options) on PATH. The [Swift generator](fixtures.swift) uses OpenSSL for ML-DSA-65 signing and ML-DSA-44 leaf public keys, checking the exact [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html#section-4) public-key wrappers. CryptoKit handles SHA-384, X-Wing HPKE and ChaCha20-Poly1305. Only the artificial seeds below may be passed on the command line. Generate a second set in a private temporary directory.

```sh
cd docs/spec/conformance
tmp=$(mktemp -d)
cp Cargo.toml Cargo.lock *.rs "$tmp/"
swift fixtures.swift > "$tmp/vectors.json" &&
  cargo test --locked --manifest-path "$tmp/Cargo.toml"
```

Signatures, encapsulations, attachment keys and ciphertexts vary. IDs, event **prefixes**, grant references, commitments and group IDs are stable for these inputs. The JSON transport uses padded standard Base64 except the literal UTF-8 `message`. The protocol uses [canonical binary and specific text encodings](../history.md#binary-conventions). Do not hash parsed JSON.

The [writer tests](writer.rs) exercise both ML-DSA parameter sets with an instrumented source of OS randomness, require a new 32-byte request per signature and inject failure. They model a protected current record before and after an owner withdrawal. The model assumes exclusive custody and durable compare-and-set. It cannot establish those properties for a real device. Test-only seed and signing helpers elsewhere create fixtures. They are outside the [provider qualification procedure](../history.md#signing-provider-contract).

## Start with one signature

Use the first **5,418 decoded bytes** of `contact`. Read the 48-byte identity, I2 and 1,952-byte raw owner key. The u16 length at offset 2,001 is 3,415. Verify the next 106 bytes under the history domain with the final 3,309 signature bytes. Only then inspect sequence 1, predecessor equal to I and empty Create. The Create head authorizes direct signing.

```
Owner ID
keys12dryanzatp3p4praw92azn6ks6dpchrzzlx3fmt7em42gkngpszaauj2xykgxzl6z8r0eexft3z55gzsm6x

Create head (unpadded Base64url)
1MWnKEPDykpg1G-VFtRVRC4KCc7STZQwrYaIh5ZTIoSsG93Uz76UKA9BsN2xm6GE
```

Verify `firstSignature` against `Hello, Keys!` followed by one LF, 13 bytes. The [S2 document](../messages.md#signed-content) is 5,512 bytes, 2,203 signed prefix bytes followed by the signature. It must name G₀. `detached` signs the same bytes with the Mac under the next grant. After the first enrollment only the device signature has current authority. After the Mac is withdrawn neither is current. These are grant checks, never proof of signing time.

## Alice's devices

Each test seed is 32 repetitions of the stated **decimal** byte. Each row shows the exclusive end offset of a complete contact prefix. Decode once, slice the bytes, then run [history replay](history.rs) from the beginning. `heads` contains all eleven heads in the same order.

| Seq | End | Event | Expected consequence |
| ---: | ---: | --- | --- |
| 1 | 5,418 | Create, owner seed 1 | Direct document signing |
| 2 | 10,788 | Mac seed 4, rights 3 | Document and chat. `proof` uses challenge 3 and `pair` checks the comparison. |
| 3 | 16,158 | Phone seed 19, rights 2 | Chat only alongside Mac |
| 4 | 20,840 | Archive seed 5 | Linked to Mac grant |
| 5 | 25,522 | Archive seed 20 | Separate recovery custody |
| 6 | 28,987 | Introduce | Carol at her second event, salt 44, scope `orchard`, handle `carol` |
| 7 | 32,452 | RevokeDevice | Mac and Archive 5 close. Phone and Archive 20 survive. |
| 8 | 35,917 | WithdrawIntroduction | Old packet cannot restore reliance |
| 9 | 41,287 | New Mac seed 21, rights 1 | Documents only, no inherited chat access |
| 10 | 44,752 | RevokeArchive | Recovery key no longer eligible for new files |
| 11 | 48,169 | Retire | No current authority |

[Device tests](devices.rs) check altered proofs, stale challenges, purpose separation, sibling survival, capacity, custodian closure, retired keys and independent durable file access. The [introduction packet](introductions.rs) includes the issuer through sequence 6 and subject through sequence 2. Verify its exact 150-byte opening before parsing. Check a wrong scope, subject substitution, second-hop trust, stale evidence and role confusion.

A separate `claims` contact uses seed 40. Three synthetic openings use salts 45–47 for a GitHub Gist, GitLab user snippet and HTTPS host. Grant 43 adds a device. Withdraw the Gist commitment, publish another with salt 48 and retire. [Offline adapter checks](claims.rs) include a numeric user ID above 2⁵³, account substitution, a changed host, missing metadata, truncation, replay and malformed input. Claims and introductions share one typed issue and withdrawal record. A separate test creates a real 216-entry signed history, reassembles two named files, checks the proof offline and imports a later withdrawal. It tests duplicate filenames, unordered object entries, swapped content, missing pieces, changed sizes, the eight-file bound and truncation. API responses are synthetic. No post was sent.

## Conversations

Bob has owner 14, device 17 and device-bound Archive recipient 18. Carol has owner 30 and chat-only tablet 31. Use Alice's authenticated history at the relevant steps of the [walkthrough](../groups.md#from-one-key-to-a-group). Conversations and contact histories have independent counters. The examples cover different possible actions and need not all occur on one timeline.

- `credentials` uses leaf seeds 64–67 for the Mac, Bob, the phone and Carol in the expanding conversation. Seeds 68–70 are independent phone, Bob and Carol leaves for a separate group. Each identity field is 3,503 bytes. It includes a device signature over the exact I, G and leaf-key hash.
- `invitations` contains the direct start, phone admission, Carol expansion and both invitations for the separate group. Policy randomness is byte 22 or 24 repeated 32 times. Intent nonces use 91–95. The result kind follows the 56-byte base. It distinguishes a group reduced to its founders from their direct chat. The direct offer is 707 bytes and the phone admission is 803. Each binding is 82 bytes. Verify role, parent, kind and the complete sorted roster. [Chat checks](chat.rs) also reject expanding a direct chat using two endpoints of one owner.
- `text` is a 47-byte C2 payload. `probe` is a 275-byte frame addressed to the phone with one 56-byte point at epoch 7. Its last 56 bytes equal the single point in `sync.heads`. The transcript stand-in at epoch n repeats byte 80+n. The three `repairs` use intent 05 under the expanded group policy. Alice’s phone sponsors Bob alone (nonce 37), then separate examples cover Bob and Carol together (96, 97). The encoded offers take 901, 997 and 997 bytes respectively. Each signed extension payload is 82 bytes. `sync.heads` and `sync.fetch` use an identical installed point and a synthetic reference and tag. They test control framing, never an assertion of authority.
- [Ordering](ordering.rs) exercises competing changes, eligible administrators, Prune versus Evict, same-device conflicts and sibling races. [Reconnection](reconnect.rs) checks path choice in all six orders of three competing paths, missing evidence, carrying closures from losing branches and a fresh join that can have a lower numeric epoch. The planner also checks the original signed decision identifiers, settlement points, interrupted continuity, deliberate readmission and replay. [Admission checks](admission.rs) cover full-tree deadlines, crash and retry decisions and byte budgets for the shared outbox. These models take provider authentication and durable state transitions as inputs.
- The [sync reader](sync.rs) is shared with the MLS tests. [Decision exchange](decisions.rs) covers an uninstalled expulsion, an equal-tip fetch, absence and return, conflicting tags, tampering, unsolicited records, duplicate references and length bounds. The planner also checks strict ancestors in every order, a shared admission before a losing expulsion, and a previously established grant view followed by withdrawal. The [repair model](repair.rs) covers per-target consent and sorted replacement sets. The [admission model](admission.rs) checks interrupted joins, spent packages and the release of ordered private handshakes only to uninterrupted endpoints on an approved route.

### Release and recovery cases

- [Release](release.rs) recomputes the plan on every delivery, local save and retry. Check a verified sibling arriving at an unchanged installed point, a missing proof, changed contact, policy block and re-enable, a dispute cleared across restart without reviving an approval, login after restart, authorization loss and wrong output or destination. Separate an already received file from a network send, including recipient continuity, a routine refresh and return on the same grant. The model checks decisions and the [file vectors](vectors.rs) check bytes.
- Retain the exact known admission or a local observation boundary for incumbents. Check the full shared interval of all readers. A new device can sponsor from a qualified later point but cannot see earlier records. [Planner tests](reconnect.rs) distinguish a completed admission and removal on a losing branch from a concurrent return. Include a third admission in all six orders, replay and incomplete evidence. Keep Prune available to survivors with no administrator.
- [Decision exchange](decisions.rs) exercises one verified action with two target owners, a sibling and a partial return. With equal points, one hint and a full interval, reduce Heads from 57,500 bytes to 156 and compare every Fetch byte. Check the full response on mismatch. Reject an empty Probe, missing epoch, retired op, wrong route, ambiguous nonce, stale parent or reused acceptance. The maximum 65,602-byte frame uses synthetic payload bytes for sizing.
- [Join recovery](admission.rs) distinguishes a consumed package from uncertain or completed installation. Check a new reservation against the previous result point, closed instance, fresh references, same live signer, continuity and both approvals in [replacement eligibility](repair.rs).
- [Delayed generations](retention.rs) models both ratchets and a common sender and group budget. Count unused keys, check 128 and 1,024, test expiry at exactly 86,400 seconds, rollback, reload, window exit and epoch change. The tests retain labels only. A deployable adapter must demonstrate real deletion.

### Private MLS handshakes

A separate [Rust test crate](mls/handshakes.rs) uses OpenMLS 0.10.0 and its libcrux provider 0.5.0. It generates throwaway keys for the experimental suite `0x0020` with ML-DSA-44 leaves and ML-DSA-65 device attestations. Use the release build to exercise the large group. Run all 16 tests serially with an uninterrupted clock. Four use real expiry and are skipped by a default Cargo run.

```sh
cargo test --release --locked --manifest-path docs/spec/conformance/mls/Cargo.toml -- --include-ignored --test-threads=1 --nocapture
```

1. **Four devices.** Start with A and B as administrators. At one parent A removes C and B removes D. The [scoped test signer](mls/evidence.rs) delegates signing to the provider, retains only these outgoing Commit fields and checks both MLS signatures with public parent keys. Recalculate the confirmed hashes and compare with an independent local installation by D and C respectively, including each tag and roster. Apply the second removal to A's preferred path. Replace B under its same grant, end B's old state, join with new keys and exchange application messages both ways in the original group. Carry the original signed sibling through a separate equal-tip Heads, Fetch and Path round trip. Check exact equality with evidence verified against the common parent.
2. **256 devices.** One founding batch. Retain one common encrypted vector and deliver 255 single-slot Welcomes. Require every device to agree on the epoch authenticator and receive a message. One run produced 2,518,787 bytes of distinct Welcome data and 558,283,995 bytes of Welcome traffic. Measure again with any provider or encoding change.
3. **Expiry.** Allow a short-lived leaf to expire on the real clock. The control deliberately omits preflight. Existing members accept the Add while the new member rejects the tree. After the incumbent's Refresh, use the reviewed replacement transition for the stranded endpoint and check all three devices. Separate runs refresh before expiry or after expiry but before the Add. Both succeed.
4. **Offline member.** Deliver three original encrypted Refreshes in order. In another group delay an Admit and the invitee’s immediate Refresh until the package expires. Confirm timely processing succeeds and the late incumbent stops at the Add. Exercise reviewed re-entry with fresh keys in the same group.
5. **Two missed Welcomes.** Wait for both first packages to expire. Neither singleton can clear the tree check. Replace both in one Commit, verify each new binding, deliver individual Welcome slots and exchange content.
6. **Expansion and decline.** With an Add queued, test both a path-only Refresh with no Welcome and the exact two-owner expansion with only the approved reference. Check the kind and the resulting recipients.
7. **Interrupted join.** Abandon a staged Welcome before installation. Check that the store has no group and a repeated Welcome cannot find the consumed package. This documents why the transaction must begin before staging.
8. **Lost device.** Check a direct Prune down to one leaf, a new grant signed by the same independent owner, a deliberate admission under the same ID and new traffic both ways.

9. **Delivery and recovery.** The [delivery trials](mls/delivery.rs) stage competing Refreshes and select one, compare generations 128 and 129 after reload, let a newer observer sponsor from an agreed shared point, and check a signed two-owner expulsion on both remaining devices. Two other runs interrupt replacement after consumption, first for a prior member and then for only the unfinished member of a joint batch. Fresh approved replacements restore traffic under the existing group ID.
10. **One Acceptance.** Carry both direct formation and replacement responses over a separate healthy MLS conversation. Use different leaves across conversations. The [same reader](sync.rs) extracts the nonce and one raw package. Verify the package with OpenMLS, compare the full signed offer binding, install the corresponding changes and exchange a new message. In the conformance run each 12,226-byte package used a 12,292-byte application frame.

The [typed constructor](mls/commit.rs) exercises all six Commit classes. The [lifecycle tests](mls/lifecycle.rs) supply approved inputs to the provider. The model and provider experiments cover different parts of the requirements.

The tests use in-memory state and supply the application approvals. The measured gap and replay behavior exercises the configured provider. The combined retention limits and expiry clock are separate policy tests. A second live device checks each signed removal against its own installed result. This covers a narrow case of the [adapter contract](../reconnect.md#what-the-mls-adapter-must-supply). General receipt-side export, detached verification of arbitrary off-branch trees, proposal references, real handoff transport and persistent crash recovery remain release gates. A staged-object interruption cannot establish platform durability. Before shipping exercise every provider write, transaction failure and restart with the actual storage and policy integration.

## Files and migration

The [file checks](vectors.rs) decrypt signed `archive` for recipients 18, 5 and 20 in that order. The 9,060 bytes include one unsigned routing prefix, three slots, the 13-byte message, the Mac's S2 signature and a chunk tag. The prefix is authenticated through HPKE and the header binding. The unsigned zero-length `emptyArchive` is 1,199 bytes including its empty chunk's tag. The descriptor `attachment` authenticates a separate `blob` in the direct group's test context at epoch 7, sent by the phone with message ID 23. `boundaries` covers lengths 0, 1,048,575, 1,048,576 and 1,048,577. File cases include wrong context, wrong slot, modified header, truncated bytes and expiry.

[Local policy checks](transition.rs) exercise independent format permissions, shared dependencies, revision races, loss of rollback state and independent replacement with the application hash disabled. Code `fe` is an artificial already-reviewed successor in the model. It does not allocate a format or implement a successor primitive.

## What remains unverified

The [release requirements](../README.md#before-release) still apply. These checks include real MLS handshakes. The repository supplies no Protocol 2 client, network service or production parsing library. The tests do not show interoperability of two MLS stacks, general detached transcript validation, KEM input safety on all providers, consent, real adapter behavior, secure deletion, isolated hardware custody or restored journal freshness. Exercise every gate against the implementation. A fixture passing alone cannot settle a security decision.
